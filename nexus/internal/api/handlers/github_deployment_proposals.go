package handlers

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

type DeploymentWorkflowVerifier interface {
	Verify(context.Context, string, string, githubactions.WorkflowScope) (githubactions.WorkflowBuild, error)
}

type GitHubDeploymentProposalsHandler struct {
	delivery DeploymentProposalsHandler
	verifier DeploymentWorkflowVerifier
	mu       sync.Mutex
	window   time.Time
	count    int
	slots    chan struct{}
}

func NewGitHubDeploymentProposalsHandler(delivery DeploymentProposalsHandler, verifier DeploymentWorkflowVerifier) *GitHubDeploymentProposalsHandler {
	return &GitHubDeploymentProposalsHandler{delivery: delivery, verifier: verifier, slots: make(chan struct{}, 4)}
}

func (h *GitHubDeploymentProposalsHandler) allow(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(h.window) >= time.Minute {
		h.window, h.count = now, 0
	}
	if h.count >= 120 {
		return false
	}
	h.count++
	return true
}

func (h *GitHubDeploymentProposalsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 || !strings.HasPrefix(headers[0], "Bearer ") || len(headers[0]) > 8200 {
		writeErr(w, "A GitHub workflow identity token is required.", "invalid_workflow", 401)
		return
	}
	if !h.allow(time.Now()) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, "Workflow submission budget reached.", "rate_limited", 429)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		writeErr(w, "Workflow submissions are busy.", "unavailable", 503)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		writeErr(w, "Use an uncompressed JSON request.", "bad_request", 400)
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = http.NewResponseController(w).SetReadDeadline(time.Time{}) }()
	var input struct {
		Target string `json:"target"`
		Digest string `json:"digest"`
	}
	if !decodeDeploymentInput(w, r, &input) || !githubactions.ValidRequestID(input.Target) || !deploymentDigest.MatchString(input.Digest) {
		writeErr(w, "Use an app's submission target and a full SHA-256 digest.", "bad_request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	proposal, err := h.submit(ctx, strings.TrimPrefix(headers[0], "Bearer "), input.Target, input.Digest, chimw.GetReqID(r.Context()))
	switch {
	case errors.Is(err, githubactions.ErrDenied), errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Workflow or target is not authorized.", "invalid_workflow", 401)
	case errors.Is(err, errDeploymentReplay), errors.Is(err, errDeploymentChanged):
		writeErr(w, "The delivery settings or submitted digest changed.", "proposal_conflict", 409)
	case err != nil:
		writeErr(w, "Workflow submission is unavailable.", "unavailable", 503)
	default:
		writeJSON(w, map[string]string{"proposalId": proposal.ID, "state": proposal.State}, http.StatusOK)
	}
}

func (h *GitHubDeploymentProposalsHandler) submit(ctx context.Context, token, target, digest, requestID string) (deploymentProposal, error) {
	db := h.delivery.DB.WithContext(ctx)
	var policy deploymentPolicy
	if err := db.First(&policy, "github_target=?", target).Error; err != nil {
		return deploymentProposal{}, err
	}
	if !policy.GitHub.Valid() || !features.Enabled(db, features.GitHub, h.delivery.GitHubEnabled) {
		return deploymentProposal{}, githubactions.ErrDenied
	}
	build, err := h.verifier.Verify(ctx, token, "nexus:deploy:"+target+":"+digest, policy.GitHub)
	if err != nil {
		return deploymentProposal{}, err
	}
	hash := sha256.Sum256([]byte("nexus:deployment-proposal\x00" + target + "\x00" + build.RunID + "\x00" + build.RunAttempt))
	id := fmt.Sprintf("%x-%x-%x-%x-%x", hash[:4], hash[4:6], hash[6:8], hash[8:10], hash[10:16])
	var proposal deploymentProposal
	err = db.Transaction(func(tx *gorm.DB) error {
		var current deploymentPolicy
		if err := tx.First(&current, "app_id=? AND github_target=?", policy.AppID, target).Error; err != nil {
			return err
		}
		if current != policy || !features.Enabled(tx, features.GitHub, h.delivery.GitHubEnabled) {
			return githubactions.ErrDenied
		}
		var app models.DeployedApp
		if err := tx.Select("id", "server_id", "compose_path").First(&app, "id=? AND server_id=?", policy.AppID, policy.GitHubServer).Error; err != nil {
			return err
		}
		grants := authorization.New(tx)
		if !grants.Check(policy.GitHubSponsor, "settings.manage", "") ||
			!grants.All(policy.GitHubSponsor, app.ServerID, "servers.read", "deployments.read", "deployments.execute") {
			return githubactions.ErrDenied
		}
		if app.ComposePath == "" || app.ComposePath != policy.ComposePath {
			return errDeploymentChanged
		}
		now := time.Now().UTC()
		input := deploymentProposalInput{RequestID: id, Image: policy.Repository + "@" + digest, PolicyRevision: policy.Revision}
		var err error
		proposal, err = submitDeploymentProposal(tx, app, policy, input, policy.GitHubSponsor, now, build)
		if err != nil {
			return err
		}
		proposal.setState(app, policy, now, "", false)
		operation, err := audit.NewID()
		if err != nil {
			return err
		}
		return audit.Append(tx, audit.Event{
			OperationID: operation, ActorID: policy.GitHubSponsor, Action: "deployment.proposal.github",
			ResourceType: "deployment_proposal", ResourceID: proposal.ID, ServerID: app.ServerID,
			Source: "domain", Outcome: "accepted", RequestID: requestID,
		})
	})
	return proposal, err
}
