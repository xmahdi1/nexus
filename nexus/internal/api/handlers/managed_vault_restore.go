package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
)

type vaultRestoreApproval struct {
	Password    string `json:"password"`
	OperationID string `json:"operationId"`
	Previous    string `json:"previous"`
	BackupSaved bool   `json:"backupSaved"`
}

func (h *ManagedVaultHandler) restoreAllowed(r *http.Request, access *auth.Access) bool {
	if !h.owner(access) || !h.enabled() || r.Context().Err() != nil {
		return false
	}
	var setup models.ManagedVaultSetup
	return h.DB.WithContext(r.Context()).First(&setup, "id=? AND owner_id=? AND confirmed_at IS NOT NULL", h.Installation, access.User.ID).Error == nil
}

func (h *ManagedVaultHandler) RestoreStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	if !h.restoreAllowed(r, access) {
		writeErr(w, "The installation owner manages Vault recovery after setup.", "forbidden", 403)
		return
	}
	status, err := h.Runtime.VaultRestoreStatus(r.Context())
	if err != nil || !h.restoreAllowed(r, access) {
		writeErr(w, "Could not check the restore. Refresh before trying again.", "vault_restore_unconfirmed", 503)
		return
	}
	writeJSON(w, status, 200)
}

func (h *ManagedVaultHandler) RestoreSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	if !h.restoreAllowed(r, access) {
		writeErr(w, "The installation owner manages Vault recovery after setup.", "forbidden", 403)
		return
	}
	if !h.restoreUpload.TryLock() {
		writeErr(w, "Another restore is being prepared.", "vault_restore_busy", 409)
		return
	}
	defer h.restoreUpload.Unlock()
	r.Body = http.MaxBytesReader(w, r.Body, vault.MaxSnapshotBytes+8192)
	approval, archive, ok := h.readRestoreUpload(w, r, access)
	defer clear(archive)
	if !ok || !h.restoreAllowed(r, access) {
		if ok {
			writeErr(w, "Vault recovery access changed.", "forbidden", 403)
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	stopWatching := auth.WatchAccess(r, cancel)
	defer stopWatching()
	audit.MarkResource(r.Context(), "managed_vault_restore", approval.OperationID)
	status, err := h.Runtime.RestoreVault(ctx, approval.OperationID, approval.Previous, archive)
	if err != nil || status.State == "unconfirmed" {
		audit.MarkRemoteUnknown(r.Context())
	}
	if err != nil || !h.restoreAllowed(r, access) {
		writeErr(w, "Restore outcome is unconfirmed. Refresh Vault and inspect its contents before continuing.", "vault_restore_unconfirmed", 503)
		return
	}
	writeJSON(w, status, 200)
}

func (h *ManagedVaultHandler) readRestoreUpload(w http.ResponseWriter, r *http.Request, access *auth.Access) (vaultRestoreApproval, []byte, bool) {
	var approval vaultRestoreApproval
	invalid := func() (vaultRestoreApproval, []byte, bool) {
		writeErr(w, "Use a Vault snapshot up to 16 MiB and confirm you saved the current backup.", "bad_request", 400)
		return vaultRestoreApproval{}, nil, false
	}
	reader, err := r.MultipartReader()
	if err != nil {
		return invalid()
	}
	part, err := reader.NextPart()
	if err != nil || part.FormName() != "approval" || part.FileName() != "" {
		return invalid()
	}
	data, err := io.ReadAll(io.LimitReader(part, 4097))
	defer clear(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err != nil || len(data) > 4096 || decoder.Decode(&approval) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(approval.Password) > 1024 || !approval.BackupSaved || !toolruntime.ValidVaultRestoreOperation(approval.OperationID, approval.Previous) {
		return invalid()
	}
	if h.Sessions.RequirePassword(access, approval.Password) != nil {
		writeErr(w, "Confirm your password and recent MFA.", "step_up_required", 403)
		return vaultRestoreApproval{}, nil, false
	}
	approval.Password = ""
	part, err = reader.NextPart()
	if err != nil || part.FormName() != "snapshot" {
		return invalid()
	}
	archive, err := io.ReadAll(io.LimitReader(part, vault.MaxSnapshotBytes+1))
	if err != nil || !vault.ValidSnapshot(archive) {
		clear(archive)
		return invalid()
	}
	if _, err := reader.NextPart(); err != io.EOF {
		clear(archive)
		return invalid()
	}
	return approval, archive, true
}

func (h *ManagedVaultHandler) ReviewRestore(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.proof(w, r)
	if !ok {
		return
	}
	if input.First != "" || input.Second != "" || !toolruntime.ValidVaultRestoreOperation(input.OperationID, "") {
		writeErr(w, "Select the restore you reviewed.", "bad_request", 400)
		return
	}
	if !h.restoreAllowed(r, access) {
		writeErr(w, "Vault recovery access changed.", "forbidden", 403)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_restore", input.OperationID)
	status, err := h.Runtime.ReviewVaultRestore(r.Context(), input.OperationID)
	if err != nil || !h.restoreAllowed(r, access) {
		writeErr(w, "Could not record the review. Check Vault and refresh.", "vault_restore_review_unconfirmed", 503)
		return
	}
	writeJSON(w, status, 200)
}
