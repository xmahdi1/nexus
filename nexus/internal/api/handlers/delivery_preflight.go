package handlers

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/operations"
)

func (h *DeploymentProposalsHandler) RecipePreflight(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	server, id := chi.URLParam(r, "id"), chi.URLParam(r, "appId")
	grants := authorization.New(h.DB)
	authorized := func() bool {
		if !access.AuthorizedNow() || !grants.Check(access.User.ID, "settings.manage", "") ||
			!grants.All(access.User.ID, server, "servers.read", "deployments.read", "deployments.execute", "compose.read", "secrets.use") {
			return false
		}
		protected, err := grants.Protected(server)
		return err == nil && (!protected || access.RecentMFA())
	}
	if !authorized() {
		writeDeploymentResult(w, access, nil, authorization.ErrDenied)
		return
	}
	var app models.DeployedApp
	if err := h.DB.WithContext(r.Context()).Select("compose_path").First(&app, "id=? AND server_id=?", id, server).Error; err != nil {
		writeDeploymentResult(w, access, nil, err)
		return
	}
	audit.MarkResource(r.Context(), "application", id)
	allowed := func() bool {
		if !authorized() || r.Context().Err() != nil {
			return false
		}
		var count int64
		return h.DB.WithContext(r.Context()).Model(&models.DeployedApp{}).
			Where("id=? AND server_id=? AND compose_path=?", id, server, app.ComposePath).Count(&count).Error == nil && count == 1
	}
	summary, err := h.Operations.InspectRelease(r.Context(), server, app.ComposePath, allowed)
	if !allowed() {
		writeDeploymentResult(w, access, nil, authorization.ErrDenied)
		return
	}
	if errors.Is(err, operations.ErrReleaseHost) {
		writeErr(w, "The host needs root SSH with a saved private key and verified host key.", "release_host_unavailable", 409)
		return
	}
	if err != nil {
		writeErr(w, "Could not check Docker and the saved Compose recipe on this host.", "release_recipe_unavailable", 409)
		return
	}
	writeDeploymentResult(w, access, summary, nil)
}
