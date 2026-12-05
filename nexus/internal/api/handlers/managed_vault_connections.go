package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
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
	Kind           string `json:"kind"`
	AppID          string `json:"appId,omitempty"`
	Path           string `json:"path"`
	State          string `json:"state"`
	Revision       int    `json:"revision"`
	ExpiresAt      string `json:"expiresAt"`
	Connected      bool   `json:"connected"`
	CleanupPending bool   `json:"cleanupPending"`
}

func (h *managedVaultConnections) view(row models.ManagedVaultConnection) vaultConnectionView {
	workload := row.Workload
	if row.WorkloadKind == "compose" {
		_, workload, _ = strings.Cut(row.Workload, "/")
	}
	return vaultConnectionView{
		ID: row.ID, ServerID: row.ServerID, Workload: workload, Kind: row.WorkloadKind, AppID: row.ComposeAppID, Path: row.Path,
		State: row.State, Revision: row.Revision, ExpiresAt: row.ExpiresAt.UTC().Format(time.RFC3339),
		Connected: row.State == "ready" && h.service.Connected(row.ID), CleanupPending: row.RevokedAt != nil && row.RemovedAt == nil,
	}
}

func (h *managedVaultConnections) composeAllowed(r *http.Request, access *auth.Access, server string) bool {
	return server != "" && h.allowed(r, access, server) && authorization.New(h.vault.DB).
		All(access.User.ID, server, "docker.read", "deployments.read", "deployments.execute")
}

func (h *managedVaultConnections) allowedConnection(r *http.Request, access *auth.Access, row models.ManagedVaultConnection) bool {
	if row.WorkloadKind == "compose" {
		return h.composeAllowed(r, access, row.ServerID)
	}
	return h.allowed(r, access, row.ServerID)
}

func (h *managedVaultConnections) ComposeTargets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	serverID, appID := r.URL.Query().Get("serverId"), r.URL.Query().Get("appId")
	allowed := func() bool {
		return len(serverID) <= 128 && h.composeAllowed(r, access, serverID)
	}
	if !allowed() {
		writeErr(w, "Compose connection access is unavailable.", "forbidden", 403)
		return
	}
	targets, err := h.service.ComposeTargets(r.Context(), serverID, appID, allowed)
	if errors.Is(err, vaultconnect.ErrInput) {
		writeErr(w, "Select a saved app on a server with a pinned SSH key.", "bad_request", 400)
		return
	}
	if err != nil {
		writeErr(w, "Could not inspect the app. Check Docker Compose and your SSH access.", "vault_compose_unavailable", 503)
		return
	}
	if targets == nil {
		targets = []vault.ComposeTarget{}
	}
	writeJSON(w, targets, 200)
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
		if h.allowedConnection(r, access, row) {
			result = append(result, h.view(row))
		}
	}
	writeJSON(w, result, 200)
}

func (h *managedVaultConnections) Attach(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	var input struct {
		Password string               `json:"password"`
		ServerID string               `json:"serverId"`
		Unit     string               `json:"unit"`
		AppID    string               `json:"appId"`
		Target   *vault.ComposeTarget `json:"target"`
		Path     string               `json:"path"`
		Approved bool                 `json:"approved"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || !input.Approved ||
		input.ServerID == "" || len(input.ServerID) > 128 || len(input.Password) > 1024 ||
		(input.Target == nil && (input.Unit == "" || input.AppID != "")) ||
		(input.Target != nil && (input.Unit != "" || vault.WorkloadSocket(input.AppID) == "")) {
		writeErr(w, "Select a server, service and secret, then approve the service restart.", "bad_request", 400)
		return
	}
	allowed := func() bool {
		if input.Target != nil {
			return h.composeAllowed(r, access, input.ServerID)
		}
		return h.allowed(r, access, input.ServerID)
	}
	if !allowed() {
		writeErr(w, "Vault connection access is unavailable.", "forbidden", 403)
		return
	}
	if h.vault.Sessions.RequirePassword(access, input.Password) != nil {
		writeErr(w, "Confirm your password and recent MFA.", "step_up_required", 403)
		return
	}
	input.Password = ""
	var row models.ManagedVaultConnection
	var err error
	if input.Target != nil {
		row, err = h.service.AttachCompose(r.Context(), input.ServerID, input.AppID, input.Path, *input.Target, allowed)
	} else {
		row, err = h.service.AttachNative(r.Context(), input.ServerID, input.Unit, input.Path, allowed)
	}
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
		message := "Could not finish the connection. Check SSH access, Python 3 and the systemd service account."
		if input.Target != nil {
			message = "Could not finish the connection. Check the selected Compose service and refresh its configuration."
		}
		writeErr(w, message, "vault_connection_unconfirmed", 503)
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
	if err == nil && h.allowedConnection(r, access, row) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := h.service.RemoveRevoked(ctx, id, func() bool { return h.allowedConnection(r, access, row) }); err != nil {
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
	if err != nil || !h.allowedConnection(r, access, row) {
		writeErr(w, "Vault connection access is unavailable.", "forbidden", 403)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_connection", id)
	if err := h.service.RemoveRevoked(r.Context(), id, func() bool { return h.allowedConnection(r, access, row) }); err != nil {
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
	allowed := func() bool { return h.allowedConnection(r, access, saved) }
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
	row, err := h.service.Rotate(r.Context(), id, input.Revision, allowed)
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
