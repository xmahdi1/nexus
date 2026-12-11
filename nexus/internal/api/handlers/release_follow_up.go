package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/operations"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	"gorm.io/gorm"
)

func (h *DeploymentProposalsHandler) FollowUp(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		access, _ := auth.FromContext(r.Context())
		if !access.AuthorizedNow() {
			writeDeploymentResult(w, access, nil, authorization.ErrDenied)
			return
		}
		server, appID, sourceID := chi.URLParam(r, "id"), chi.URLParam(r, "appId"), chi.URLParam(r, "proposalId")
		var input struct {
			RequestID      string `json:"requestId"`
			TargetServer   string `json:"targetServer,omitempty"`
			TargetApp      string `json:"targetApp,omitempty"`
			PolicyRevision int    `json:"policyRevision"`
		}
		if !decodeDeploymentInput(w, r, &input) || !deploymentRequestID.MatchString(input.RequestID) || input.PolicyRevision < 1 ||
			(kind == "promotion" && (input.TargetApp == "" || input.TargetServer == "" || input.TargetApp == appID)) ||
			(kind == "rollback" && (input.TargetApp != "" || input.TargetServer != "")) {
			writeDeploymentResult(w, access, nil, errDeploymentInput)
			return
		}
		if kind == "rollback" {
			input.TargetApp, input.TargetServer = appID, server
		}
		var result deploymentProposal
		err := h.DB.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
			grants := authorization.New(tx)
			if !access.AuthorizedNow() || !grants.All(access.User.ID, input.TargetServer, "servers.read", "deployments.read", "deployments.execute") {
				return authorization.ErrDenied
			}
			protected, err := grants.Protected(input.TargetServer)
			if err != nil {
				return err
			}
			if protected && !access.RecentMFA() {
				return authorization.ErrDenied
			}

			var source deploymentProposal
			if err := tx.First(&source, "id=? AND server_id=? AND app_id=?", sourceID, server, appID).Error; err != nil {
				return err
			}
			var registered models.DeployedApp
			if err := tx.Select("id").First(&registered, "id=? AND server_id=?", appID, server).Error; err != nil {
				return err
			}
			var run models.SupervisedRun
			if err := tx.First(&run, "id=? AND server_id=? AND action=? AND operation_context=?",
				operations.ReleaseRunID(sourceID), server, remoteaction.ApprovedRelease, sourceID).Error; err != nil {
				return err
			}
			var target models.DeployedApp
			if err := tx.Select("id", "server_id", "compose_path").First(&target, "id=? AND server_id=?", input.TargetApp, input.TargetServer).Error; err != nil {
				return err
			}
			var policy deploymentPolicy
			if err := tx.First(&policy, "app_id=?", target.ID).Error; err != nil {
				return err
			}
			now := time.Now().UTC()
			followUp := deploymentProposalInput{RequestID: input.RequestID, Image: source.Image, PolicyRevision: input.PolicyRevision, SourceKind: kind, SourceProposalID: source.ID}
			if kind == "promotion" {
				if run.FinishedAt == nil || run.VerifiedAt == nil || run.State != "exited" || run.ExitCode == nil || *run.ExitCode != 0 {
					return operations.ErrReleaseApproval
				}
			} else {
				if policy.Revision != source.PolicyRevision || policy.Service != source.Service {
					return errDeploymentChanged
				}
				latest, err := operations.LatestAppRollout(tx, server, appID, source.Service, "")
				if err != nil || latest.ID != run.ID {
					return operations.ErrReleaseApproval
				}
				followUp.Image, err = h.Operations.PreviousImage(run)
				if err != nil || followUp.Image == source.Image {
					return operations.ErrReleaseApproval
				}
			}
			result, err = submitDeploymentProposal(tx, target, policy, followUp, access.User.ID, now, githubactions.WorkflowBuild{})
			if err != nil {
				return err
			}
			result.setState(target, policy, now, access.User.ID, grants.Check(access.User.ID, "deployments.approve", target.ServerID))
			audit.MarkResource(r.Context(), "deployment_proposal", result.ID)
			return nil
		})
		if errors.Is(err, operations.ErrReleaseApproval) && access.AuthorizedNow() {
			writeErr(w, "The selected rollout has no current verified release record for this action.", "release_unavailable", 409)
			return
		}
		writeDeploymentResult(w, access, result, err)
	}
}
