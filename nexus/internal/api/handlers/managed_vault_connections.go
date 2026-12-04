package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/vault"
	"github.com/xmahdi1/nexus/internal/vaultconnect"
)

type managedVaultConnections struct {
	vault   *ManagedVaultHandler
	service *vaultconnect.Service
}

func ManagedVaultConnections(vault *ManagedVaultHandler, service *vaultconnect.Service) *managedVaultConnections {
	return &managedVaultConnections{vault: vault, service: service}
}

type vaultConnectionView struct {
	ID             string `json:"id"`
	ServerID       string `json:"serverId"`
	Workload       string `json:"workload"`
	Path           string `json:"path"`
	State          string `json:"state"`
	Revision       int    `json:"revision"`
	ExpiresAt      string `json:"expiresAt"`
	Connected      bool   `json:"connected"`
	CleanupPending bool   `json:"cleanupPending"`
}

func (h *managedVaultConnections) view(row models.ManagedVaultConnection) vaultConnectionView {
	return vaultConnectionView{
		ID: row.ID, ServerID: row.ServerID, Workload: row.Workload, Path: row.Path,
		State: row.State, Revision: row.Revision, ExpiresAt: row.ExpiresAt.UTC().Format(time.RFC3339),
		Connected: row.State == "ready" && h.service.Connected(row.ID), CleanupPending: row.RevokedAt != nil && row.RemovedAt == nil,
	}
}

func (h *managedVaultConnections) allowed(r *http.Request, access *auth.Access, server string) bool {
	if !h.vault.restoreAllowed(r, access) {
		return false
	}
	policy := authorization.New(h.vault.DB)
	return policy.All(access.User.ID, "", "secrets.use", "secrets.reveal") &&
		(server == "" || policy.All(access.User.ID, server, "servers.read", "servers.execute"))
}

func (h *managedVaultConnections) List(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	if !h.allowed(r, access, "") {
		writeErr(w, "The installation owner manages Vault connections.", "forbidden", 403)
		return
	}
	rows, err := h.service.List(r.Context())
	if err != nil {
		writeErr(w, "Vault connections are unavailable.", "vault_connections_unavailable", 503)
		return
	}
	result := make([]vaultConnectionView, 0, len(rows))
	for _, row := range rows {
		if h.allowed(r, access, row.ServerID) {
			result = append(result, h.view(row))
		}
	}
	writeJSON(w, result, 200)
}

func (h *managedVaultConnections) Attach(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	var input struct {
		Password string `json:"password"`
		ServerID string `json:"serverId"`
		Unit     string `json:"unit"`
		Path     string `json:"path"`
		Approved bool   `json:"approved"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || !input.Approved ||
		input.ServerID == "" || len(input.ServerID) > 128 || len(input.Password) > 1024 {
		writeErr(w, "Select a server, service and secret, then approve the service restart.", "bad_request", 400)
		return
	}
	allowed := func() bool { return h.allowed(r, access, input.ServerID) }
	if !allowed() {
		writeErr(w, "Vault connection access is unavailable.", "forbidden", 403)
		return
	}
	if h.vault.Sessions.RequirePassword(access, input.Password) != nil {
		writeErr(w, "Confirm your password and recent MFA.", "step_up_required", 403)
		return
	}
	input.Password = ""
	row, err := h.service.AttachNative(r.Context(), input.ServerID, input.Unit, input.Path, allowed)
	if row.ID != "" {
		audit.MarkResource(r.Context(), "managed_vault_connection", row.ID)
	}
	switch {
	case errors.Is(err, vaultconnect.ErrInput):
		writeErr(w, err.Error(), "bad_request", 400)
	case errors.Is(err, vaultconnect.ErrConflict):
		writeErr(w, err.Error(), "vault_connection_conflict", 409)
	case err != nil || !allowed():
		audit.MarkRemoteUnknown(r.Context())
		writeErr(w, "Could not finish the connection. Check the target has a pinned SSH key, administrator access, Python 3 and a dedicated systemd service account.", "vault_connection_unconfirmed", 503)
	default:
		writeJSON(w, h.view(row), 201)
	}
}

func (h *managedVaultConnections) Revoke(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.vault.proof(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "connectionId")
	if vault.WorkloadSocket(id) == "" || input.First != "" || input.Second != "" || input.OperationID != "" {
		writeErr(w, "Select a Vault connection.", "bad_request", 400)
		return
	}
	if !h.allowed(r, access, "") {
		writeErr(w, "Vault connection access changed.", "forbidden", 403)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_connection", id)
	if err := h.service.Revoke(r.Context(), id); err != nil {
		writeErr(w, "Could not revoke the connection.", "vault_connection_unavailable", 503)
		return
	}
	row, err := h.service.Get(r.Context(), id)
	if err == nil && h.allowed(r, access, row.ServerID) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := h.service.RemoveRevoked(ctx, id, func() bool { return h.allowed(r, access, row.ServerID) }); err != nil {
			audit.MarkRemoteUnknown(r.Context())
		}
	}
	w.WriteHeader(204)
}

func (h *managedVaultConnections) Cleanup(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.vault.proof(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "connectionId")
	if vault.WorkloadSocket(id) == "" || input.First != "" || input.Second != "" || input.OperationID != "" {
		writeErr(w, "Select a Vault connection.", "bad_request", 400)
		return
	}
	row, err := h.service.Get(r.Context(), id)
	if err != nil || !h.allowed(r, access, row.ServerID) {
		writeErr(w, "Vault connection access is unavailable.", "forbidden", 403)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_connection", id)
	if err := h.service.RemoveRevoked(r.Context(), id, func() bool { return h.allowed(r, access, row.ServerID) }); err != nil {
		audit.MarkRemoteUnknown(r.Context())
		writeErr(w, "Access is revoked. The server cleanup is still pending.", "vault_connection_unconfirmed", 503)
		return
	}
	w.WriteHeader(204)
}

func (h *managedVaultConnections) Rotate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := chi.URLParam(r, "connectionId")
	access, _ := auth.FromContext(r.Context())
	var input struct {
		Password string `json:"password"`
		Approved bool   `json:"approved"`
		Revision int    `json:"revision"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || !input.Approved ||
		vault.WorkloadSocket(id) == "" || input.Revision < 1 || len(input.Password) > 1024 {
		writeErr(w, "Select a connection and approve the service restart.", "bad_request", 400)
		return
	}
	saved, err := h.service.Get(r.Context(), id)
	allowed := func() bool { return h.allowed(r, access, saved.ServerID) }
	if err != nil || !allowed() {
		writeErr(w, "Vault connection access is unavailable.", "forbidden", 403)
		return
	}
	if h.vault.Sessions.RequirePassword(access, input.Password) != nil {
		writeErr(w, "Confirm your password and recent MFA.", "step_up_required", 403)
		return
	}
	input.Password = ""
	audit.MarkResource(r.Context(), "managed_vault_connection", id)
	row, err := h.service.RotateNative(r.Context(), id, input.Revision, allowed)
	switch {
	case errors.Is(err, vaultconnect.ErrConflict):
		writeErr(w, "The connection changed. Refresh and try again.", "vault_connection_conflict", 409)
	case err != nil || !allowed():
		audit.MarkRemoteUnknown(r.Context())
		writeErr(w, "Could not finish rotating the connection.", "vault_connection_unconfirmed", 503)
	default:
		writeJSON(w, h.view(row), 200)
	}
}
