package handlers

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/operations"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	"gorm.io/gorm"
)

func (h *DeploymentProposalsHandler) Deploy(w http.ResponseWriter, r *http.Request) {
	access, _ := auth.FromContext(r.Context())
	if !access.AuthorizedNow() {
		writeErr(w, "Deployment access denied.", "forbidden", 403)
		return
	}
	server, app, proposal := chi.URLParam(r, "id"), chi.URLParam(r, "appId"), chi.URLParam(r, "proposalId")
	audit.MarkResource(r.Context(), "job_run", operations.ReleaseRunID(proposal))
	run, err := h.Operations.StartApprovedRelease(r.Context(), access.User.ID, access.Session.ID, server, app, proposal)
	if !access.AuthorizedNow() {
		if run.ID != "" {
			audit.MarkRemoteUnknown(r.Context())
		}
		writeErr(w, "Deployment access changed. Check the retained run before trying again.", "forbidden", 403)
		return
	}
	if run.ID != "" {
		if err != nil || run.State == "unknown" || run.State == "dispatching" {
			audit.MarkRemoteUnknown(r.Context())
		}
		writeJSON(w, run, http.StatusAccepted)
		return
	}
	switch {
	case errors.Is(err, authorization.ErrDenied):
		writeErr(w, "Deployment access denied.", "forbidden", 403)
	case errors.Is(err, operations.ErrDisabled):
		writeErr(w, "Enable supervised operations in Settings to deploy an approved image.", "feature_disabled", 409)
	case errors.Is(err, gorm.ErrRecordNotFound), errors.Is(err, operations.ErrReleaseApproval):
		writeErr(w, "A current approval is required for this app and image.", "proposal_unavailable", 409)
	case errors.Is(err, operations.ErrReleaseHost), errors.Is(err, operations.ErrBusy), errors.Is(err, operations.ErrConflict):
		writeErr(w, err.Error(), "operation_conflict", 409)
	case errors.Is(err, remoteaction.ErrInput):
		writeErr(w, "This app is not eligible for a supervised Compose rollout.", "bad_request", 400)
	default:
		writeErr(w, "Deployment could not be reserved.", "storage_unavailable", 503)
	}
}
