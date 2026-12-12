package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/operations"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	"gorm.io/gorm"
)

type DeploymentProposalsHandler struct {
	DB            *gorm.DB
	GitHubEnabled bool
	Operations    *operations.Service
}

type deploymentPolicy struct {
	AppID                 string                      `gorm:"primaryKey" json:"-"`
	ComposePath           string                      `json:"-"`
	Service               string                      `json:"service"`
	Repository            string                      `json:"repository"`
	ComposeRevision       string                      `json:"composeRevision"`
	RequireSecondReviewer bool                        `json:"requireSecondReviewer"`
	Revision              int                         `json:"revision"`
	GitHub                githubactions.WorkflowScope `gorm:"embedded;embeddedPrefix:github_" json:"github"`
	GitHubTarget          string                      `gorm:"column:github_target" json:"githubTarget,omitempty"`
	GitHubSponsor         string                      `gorm:"column:github_sponsor" json:"-"`
	GitHubServer          string                      `gorm:"column:github_server" json:"-"`
	Environment           string                      `json:"environment"`
	RequireHealth         bool                        `json:"requireHealth"`
	RequireAttestation    bool                        `json:"requireAttestation"`
	NeedsConfigReview     bool                        `json:"-"`
	ConfigDigest          string                      `json:"-"`
}

type deploymentProposal struct {
	ID                    string                      `gorm:"primaryKey" json:"id"`
	AppID                 string                      `json:"appId"`
	ServerID              string                      `json:"serverId"`
	ComposePath           string                      `json:"-"`
	Service               string                      `json:"service"`
	ComposeRevision       string                      `json:"composeRevision"`
	Image                 string                      `json:"image"`
	PolicyRevision        int                         `json:"policyRevision"`
	RequireSecondReviewer bool                        `json:"requireSecondReviewer"`
	SubmittedBy           string                      `json:"submittedBy"`
	CreatedAt             time.Time                   `json:"createdAt"`
	ExpiresAt             time.Time                   `json:"expiresAt"`
	ApprovedBy            string                      `json:"approvedBy,omitempty"`
	ApprovedAt            *time.Time                  `json:"approvedAt,omitempty"`
	State                 string                      `gorm:"-" json:"state"`
	CanApprove            bool                        `gorm:"-" json:"canApprove"`
	GitHub                githubactions.WorkflowBuild `gorm:"embedded;embeddedPrefix:github_" json:"github"`
	Rollout               *models.SupervisedRun       `gorm:"-" json:"rollout,omitempty"`
	SourceProposalID      string                      `json:"-"`
	SourceKind            string                      `json:"sourceKind,omitempty"`
	Environment           string                      `json:"environment,omitempty"`
	RequireHealth         bool                        `json:"requireHealth"`
	RequireAttestation    bool                        `json:"requireAttestation"`
}

type deploymentPolicyInput struct {
	Service               string                       `json:"service"`
	Repository            string                       `json:"repository"`
	ComposeRevision       string                       `json:"composeRevision"`
	RequireSecondReviewer *bool                        `json:"requireSecondReviewer"`
	Revision              int                          `json:"revision"`
	GitHub                *githubactions.WorkflowScope `json:"github"`
	Environment           *string                      `json:"environment"`
	RequireHealth         *bool                        `json:"requireHealth"`
	RequireAttestation    *bool                        `json:"requireAttestation"`
}

type deploymentProposalInput struct {
	RequestID        string `json:"requestId"`
	Image            string `json:"image"`
	PolicyRevision   int    `json:"policyRevision"`
	SourceProposalID string `json:"-"`
	SourceKind       string `json:"-"`
}

var (
	deploymentEnvironment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,47}$`)
	deploymentService     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	deploymentRepository  = regexp.MustCompile(`^(?:[a-z0-9]+(?:[.-][a-z0-9]+)*)(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+$`)
	deploymentDigest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	deploymentRequestID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	errDeploymentInput    = errors.New("invalid deployment input")
	errDeploymentPolicy   = errors.New("invalid delivery policy")
	errDeploymentChanged  = errors.New("deployment settings changed or proposal expired")
	errDeploymentReplay   = errors.New("request ID already used")
	errSecondReviewer     = errors.New("approval requires another reviewer")
	errSubmitterRevoked   = errors.New("submitter lost deployment access")
)

var errAttestationPolicy = errors.New("attestation needs a configured GitHub workflow")

func decodeDeploymentInput(w http.ResponseWriter, r *http.Request, input any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	return decoder.Decode(input) == nil && decoder.Decode(new(any)) == io.EOF
}

func (h *DeploymentProposalsHandler) RegisteredApps(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	apps := []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}{}
	err := h.DB.WithContext(r.Context()).Model(&models.DeployedApp{}).Select("id", "name").
		Where("server_id=?", chi.URLParam(r, "id")).Order("name, id").Find(&apps).Error
	writeDeploymentResult(w, access, apps, err)
}

// Serve has no SSH dependencies. The configured revision is an operator's
// record of the reviewed file. A future executor must verify the live file.
func (h *DeploymentProposalsHandler) Serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	if !access.AuthorizedNow() {
		writeDeploymentResult(w, access, nil, authorization.ErrDenied)
		return
	}
	server, appID := chi.URLParam(r, "id"), chi.URLParam(r, "appId")
	proposalID := chi.URLParam(r, "proposalId")
	var settings deploymentPolicyInput
	var input deploymentProposalInput
	switch {
	case r.Method == http.MethodPut:
		if !decodeDeploymentInput(w, r, &settings) {
			writeDeploymentResult(w, access, nil, errDeploymentPolicy)
			return
		}
		registry, _, _ := strings.Cut(settings.Repository, "/")
		if !deploymentService.MatchString(settings.Service) ||
			len(settings.Repository) > 255 || !deploymentRepository.MatchString(settings.Repository) ||
			(registry != "localhost" && !strings.ContainsAny(registry, ".:")) ||
			!deploymentDigest.MatchString(settings.ComposeRevision) || settings.Revision < 0 {
			writeDeploymentResult(w, access, nil, errDeploymentPolicy)
			return
		}
		if settings.GitHub != nil && *settings.GitHub != (githubactions.WorkflowScope{}) && !settings.GitHub.Valid() {
			writeErr(w, "Enter the GitHub repository, numeric repository ID, workflow file and branch.", "bad_request", 400)
			return
		}
		if settings.Environment != nil {
			*settings.Environment = strings.TrimSpace(*settings.Environment)
			if *settings.Environment != "" && !deploymentEnvironment.MatchString(*settings.Environment) {
				writeErr(w, "Enter an environment name up to 48 characters.", "bad_request", 400)
				return
			}
		}
	case r.Method == http.MethodPost && proposalID == "":
		if !decodeDeploymentInput(w, r, &input) || !deploymentRequestID.MatchString(input.RequestID) ||
			len(input.Image) > 327 || input.PolicyRevision < 1 {
			writeDeploymentResult(w, access, nil, errDeploymentInput)
			return
		}
	}
	var result any
	query := h.DB.WithContext(r.Context())
	run := func(tx *gorm.DB) error {
		if !access.AuthorizedNow() {
			return authorization.ErrDenied
		}
		var app models.DeployedApp
		if err := tx.Select("id", "server_id", "compose_path").First(&app, "id=? AND server_id=?", appID, server).Error; err != nil {
			return err
		}
		var policy deploymentPolicy
		if err := tx.First(&policy, "app_id=?", appID).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		now := time.Now().UTC()
		grants := authorization.New(tx)
		switch {
		case r.Method == http.MethodGet:
			proposals := []deploymentProposal{}
			if err := tx.Where("server_id=? AND app_id=?", server, appID).Order("created_at DESC, id DESC").Limit(100).Find(&proposals).Error; err != nil {
				return err
			}
			canApprove := grants.Check(access.User.ID, "deployments.approve", server)
			ids := make([]string, 0, len(proposals))
			for i := range proposals {
				proposals[i].setState(app, policy, now, access.User.ID, canApprove)
				ids = append(ids, operations.ReleaseRunID(proposals[i].ID))
			}
			if len(ids) != 0 {
				var runs []models.SupervisedRun
				if err := tx.Where("id IN ? AND server_id=? AND action=?", ids, server, remoteaction.ApprovedRelease).Find(&runs).Error; err != nil {
					return err
				}
				byProposal := make(map[string]*models.SupervisedRun, len(runs))
				for i := range runs {
					byProposal[runs[i].OperationContext] = &runs[i]
				}
				for i := range proposals {
					proposals[i].Rollout = byProposal[proposals[i].ID]
				}
			}
			pipeline, err := latestAppPipeline(tx, server, appID)
			if err != nil {
				return err
			}
			result = struct {
				Policy        deploymentPolicy     `json:"policy"`
				NeedsRevision bool                 `json:"needsRevision"`
				Proposals     []deploymentProposal `json:"proposals"`
				ReviewerIDs   map[string]string    `json:"userNames"`
				Pipeline      appPipelineDraft     `json:"pipeline"`
			}{policy, policy.NeedsConfigReview || (policy.Revision != 0 && app.ComposePath != policy.ComposePath), proposals, deploymentUserNames(tx, proposals), pipeline}
			return nil
		case r.Method == http.MethodPut:
			if !grants.Check(access.User.ID, "settings.manage", "") {
				return authorization.ErrDenied
			}
			if settings.Revision != policy.Revision || app.ComposePath == "" || (policy.NeedsConfigReview && policy.ConfigDigest != settings.ComposeRevision) {
				return errDeploymentChanged
			}
			requireSecond := policy.RequireSecondReviewer
			if settings.RequireSecondReviewer != nil {
				requireSecond = *settings.RequireSecondReviewer
			}
			next := deploymentPolicy{
				AppID: app.ID, ComposePath: app.ComposePath, Service: settings.Service, Repository: settings.Repository,
				ComposeRevision: settings.ComposeRevision, RequireSecondReviewer: requireSecond, Revision: policy.Revision,
				GitHub: policy.GitHub, GitHubTarget: policy.GitHubTarget, GitHubSponsor: policy.GitHubSponsor, GitHubServer: policy.GitHubServer,
				Environment:   policy.Environment,
				RequireHealth: policy.RequireHealth, RequireAttestation: policy.RequireAttestation}
			if settings.Environment != nil {
				next.Environment = *settings.Environment
			}
			if settings.RequireHealth != nil {
				next.RequireHealth = *settings.RequireHealth
			}
			if settings.RequireAttestation != nil {
				next.RequireAttestation = *settings.RequireAttestation
			}
			if settings.GitHub != nil && *settings.GitHub != policy.GitHub {
				next.GitHub = *settings.GitHub
				next.GitHubSponsor = access.User.ID
				if next.GitHub == (githubactions.WorkflowScope{}) {
					next.GitHubSponsor = ""
				}
			}
			if next.GitHubSponsor != "" {
				next.GitHubServer = app.ServerID
			}
			if next.RequireAttestation && !next.GitHub.Valid() {
				return errAttestationPolicy
			}
			if next != policy {
				next.Revision++
				next.GitHubTarget = ""
				if next.GitHubSponsor != "" {
					var err error
					next.GitHubTarget, err = audit.NewID()
					if err != nil {
						return err
					}
				} else {
					next.GitHubServer = ""
				}
				if err := tx.Save(&next).Error; err != nil {
					return err
				}
			}
			audit.MarkResource(r.Context(), "deployment_policy", app.ID)
			result = next
			return nil
		case proposalID == "":
			proposal, err := submitDeploymentProposal(tx, app, policy, input, access.User.ID, now, githubactions.WorkflowBuild{})
			if err != nil {
				return err
			}
			proposal.setState(app, policy, now, access.User.ID, grants.Check(access.User.ID, "deployments.approve", server))
			audit.MarkResource(r.Context(), "deployment_proposal", proposal.ID)
			result = proposal
			return nil
		default:
			var proposal deploymentProposal
			if err := tx.First(&proposal, "id=? AND app_id=? AND server_id=?", proposalID, app.ID, server).Error; err != nil {
				return err
			}
			proposal.setState(app, policy, now, access.User.ID, true)
			if proposal.State == "expired" || proposal.State == "invalidated" {
				return errDeploymentChanged
			}
			if proposal.RequireSecondReviewer && proposal.SubmittedBy == access.User.ID {
				return errSecondReviewer
			}
			if !grants.All(proposal.SubmittedBy, server, "servers.read", "deployments.read", "deployments.execute") {
				return errSubmitterRevoked
			}
			if proposal.GitHub.RunID != "" && (!grants.Check(proposal.SubmittedBy, "settings.manage", "") ||
				!features.Enabled(tx, features.GitHub, h.GitHubEnabled)) {
				return errSubmitterRevoked
			}
			if proposal.ApprovedAt == nil {
				proposal.ApprovedBy, proposal.ApprovedAt = access.User.ID, &now
				if err := tx.Model(&proposal).Updates(map[string]any{"approved_by": proposal.ApprovedBy, "approved_at": now}).Error; err != nil {
					return err
				}
				if err := grants.Record(access.User.ID, "deployment.proposal.approve", proposal.ID, "approved", chimw.GetReqID(r.Context()), access.Session.ID); err != nil {
					return err
				}
			}
			proposal.setState(app, policy, now, access.User.ID, true)
			audit.MarkResource(r.Context(), "deployment_proposal", proposal.ID)
			result = proposal
			return nil
		}
	}
	var err error
	if r.Method == http.MethodGet {
		err = run(query)
	} else {
		err = query.Transaction(run)
	}
	writeDeploymentResult(w, access, result, err)
}

func submitDeploymentProposal(tx *gorm.DB, app models.DeployedApp, policy deploymentPolicy, input deploymentProposalInput, actor string, now time.Time, build githubactions.WorkflowBuild) (deploymentProposal, error) {
	var proposal deploymentProposal
	err := tx.First(&proposal, "id=?", input.RequestID).Error
	if err == nil {
		if proposal.AppID != app.ID || proposal.ServerID != app.ServerID || proposal.SubmittedBy != actor ||
			proposal.Image != input.Image || proposal.PolicyRevision != input.PolicyRevision || proposal.GitHub != build ||
			proposal.SourceKind != input.SourceKind || proposal.SourceProposalID != input.SourceProposalID {
			return deploymentProposal{}, errDeploymentReplay
		}
		return proposal, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return proposal, err
	}
	if policy.NeedsConfigReview || policy.Revision != input.PolicyRevision || app.ComposePath != policy.ComposePath || app.ComposePath == "" {
		return proposal, errDeploymentChanged
	}
	repository, digest, ok := strings.Cut(input.Image, "@")
	if !ok || repository != policy.Repository || !deploymentDigest.MatchString(digest) {
		return proposal, errDeploymentInput
	}
	proposal = deploymentProposal{
		ID: input.RequestID, AppID: app.ID, ServerID: app.ServerID, ComposePath: app.ComposePath,
		Service: policy.Service, ComposeRevision: policy.ComposeRevision, Image: input.Image, PolicyRevision: policy.Revision,
		RequireSecondReviewer: policy.RequireSecondReviewer, SubmittedBy: actor, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
		GitHub: build, SourceKind: input.SourceKind, SourceProposalID: input.SourceProposalID, Environment: policy.Environment,
		RequireHealth: policy.RequireHealth, RequireAttestation: policy.RequireAttestation}
	return proposal, tx.Create(&proposal).Error
}

func (p *deploymentProposal) setState(app models.DeployedApp, policy deploymentPolicy, now time.Time, actor string, canApprove bool) {
	switch {
	case p.PolicyRevision != policy.Revision || p.ComposePath != app.ComposePath:
		p.State = "invalidated"
	case !p.ExpiresAt.After(now):
		p.State = "expired"
	case p.ApprovedAt != nil:
		p.State = "approved"
	default:
		p.State = "pending"
	}
	p.CanApprove = p.State == "pending" && canApprove && (!p.RequireSecondReviewer || p.SubmittedBy != actor)
}

func deploymentUserNames(tx *gorm.DB, proposals []deploymentProposal) map[string]string {
	ids := make([]string, 0, len(proposals)*2)
	for _, proposal := range proposals {
		ids = append(ids, proposal.SubmittedBy, proposal.ApprovedBy)
		if proposal.Rollout != nil {
			ids = append(ids, proposal.Rollout.ActorID)
		}
	}
	var users []models.User
	names := map[string]string{}
	if len(ids) != 0 && tx.Select("id", "username").Find(&users, "id IN ?", ids).Error == nil {
		for _, user := range users {
			names[user.ID] = user.Username
		}
	}
	return names
}

func writeDeploymentResult(w http.ResponseWriter, access *auth.Access, result any, err error) {
	switch {
	case !access.AuthorizedNow() || errors.Is(err, authorization.ErrDenied):
		writeErr(w, "Deployment access denied.", "forbidden", 403)
	case errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "App or proposal unavailable.", "not_found", 404)
	case errors.Is(err, errDeploymentInput):
		writeErr(w, "Use a registered image repository and a full SHA-256 digest.", "bad_request", 400)
	case errors.Is(err, errAttestationPolicy):
		writeErr(w, "Configure the trusted GitHub workflow before requiring a build attestation.", "bad_request", 400)
	case errors.Is(err, errDeploymentPolicy):
		writeErr(w, "Enter a Compose service, a qualified image repository and a full Compose SHA-256 digest.", "bad_request", 400)
	case errors.Is(err, errDeploymentReplay):
		writeErr(w, "This request ID has already been used.", "request_conflict", 409)
	case errors.Is(err, errSecondReviewer):
		writeErr(w, "This app requires another reviewer.", "second_reviewer_required", 409)
	case errors.Is(err, errSubmitterRevoked):
		writeErr(w, "The submitter no longer has deployment access.", "submitter_revoked", 409)
	case errors.Is(err, errDeploymentChanged):
		writeErr(w, "The settings changed or the proposal expired. Refresh and try again.", "proposal_conflict", 409)
	case err != nil:
		writeErr(w, "Deployment proposals are unavailable.", "deployment_unavailable", 503)
	default:
		writeJSON(w, result, http.StatusOK)
	}
}
