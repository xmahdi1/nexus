package handlers

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

type pipelineCheck struct {
	Kind      string `json:"kind"`
	Directory string `json:"directory"`
}

type appPipelineDraft struct {
	AppID     string          `gorm:"primaryKey" json:"-"`
	ServerID  string          `json:"-"`
	Revision  int             `gorm:"primaryKey;autoIncrement:false" json:"revision"`
	Checks    []pipelineCheck `gorm:"serializer:json" json:"checks"`
	UpdatedBy string          `json:"-"`
	UpdatedAt time.Time       `json:"-"`
}

var pipelineDirectory = regexp.MustCompile(`^[a-zA-Z0-9._/-]{1,120}$`)

func validPipelineChecks(checks []pipelineCheck) bool {
	if len(checks) == 0 || len(checks) > 8 {
		return false
	}
	for _, check := range checks {
		switch check.Kind {
		case "dockerfile", "node", "go":
		default:
			return false
		}
		if check.Directory == "." {
			continue
		}
		if !pipelineDirectory.MatchString(check.Directory) {
			return false
		}
		for _, part := range strings.Split(check.Directory, "/") {
			if part == "" || part == "." || part == ".." {
				return false
			}
		}
	}
	return true
}

func latestAppPipeline(tx *gorm.DB, server, app string) (appPipelineDraft, error) {
	var draft appPipelineDraft
	err := tx.Where("server_id=? AND app_id=?", server, app).Order("revision DESC").Take(&draft).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return appPipelineDraft{Checks: []pipelineCheck{{Kind: "dockerfile", Directory: "."}}}, nil
	}
	return draft, err
}

func (h *DeploymentProposalsHandler) SavePipeline(w http.ResponseWriter, r *http.Request) {
	access, _ := auth.FromContext(r.Context())
	if !access.AuthorizedNow() {
		writeDeploymentResult(w, access, nil, authorization.ErrDenied)
		return
	}
	var input struct {
		Revision       int             `json:"revision"`
		PolicyRevision int             `json:"policyRevision"`
		Checks         []pipelineCheck `json:"checks"`
	}
	if !decodeDeploymentInput(w, r, &input) || !validPipelineChecks(input.Checks) ||
		input.Revision < 0 || input.PolicyRevision < 1 {
		writeErr(w, "Choose valid checks and repository-relative working directories.", "bad_request", 400)
		return
	}

	server, appID := chi.URLParam(r, "id"), chi.URLParam(r, "appId")
	var result appPipelineDraft
	err := h.DB.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
		if !access.AuthorizedNow() || !authorization.New(tx).Check(access.User.ID, "settings.manage", "") {
			return authorization.ErrDenied
		}
		var app models.DeployedApp
		if err := tx.Select("id").First(&app, "id=? AND server_id=?", appID, server).Error; err != nil {
			return err
		}
		var policy deploymentPolicy
		if err := tx.First(&policy, "app_id=?", appID).Error; err != nil {
			return err
		}
		if policy.Revision != input.PolicyRevision || policy.GitHubTarget == "" || !strings.HasPrefix(policy.Repository, "ghcr.io/") {
			return errDeploymentChanged
		}
		last, err := latestAppPipeline(tx, server, appID)
		if err != nil {
			return err
		}
		if last.Revision != input.Revision {
			return errDeploymentChanged
		}
		result = appPipelineDraft{AppID: appID, ServerID: server, Revision: last.Revision + 1, Checks: input.Checks, UpdatedBy: access.User.ID}
		if err := tx.Create(&result).Error; err != nil {
			return err
		}
		audit.MarkResource(r.Context(), "application", appID)
		return nil
	})
	writeDeploymentResult(w, access, result, err)
}
