package handlers

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
	"gorm.io/gorm"
)

type ManagedVaultHandler struct {
	DB            *gorm.DB
	Sessions      *auth.Service
	Runtime       *toolruntime.Client
	Installation  string
	Key           []byte
	restoreUpload sync.Mutex
}

func (h *ManagedVaultHandler) Snapshot(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.proof(w, r)
	if !ok {
		return
	}
	if input.First != "" || input.Second != "" || input.OperationID != "" {
		writeErr(w, "Invalid Vault snapshot request.", "bad_request", 400)
		return
	}
	var setup models.ManagedVaultSetup
	if h.DB.WithContext(r.Context()).First(&setup, "id=? AND owner_id=? AND confirmed_at IS NOT NULL", h.Installation, access.User.ID).Error != nil {
		writeErr(w, "Complete Vault setup before downloading a snapshot.", "vault_setup_required", 409)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	stopWatching := auth.WatchAccess(r, cancel)
	defer stopWatching()
	if !h.owner(access) || !h.enabled() || ctx.Err() != nil {
		writeErr(w, "Vault access changed.", "forbidden", 403)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_snapshot", h.Installation)
	archive, err := h.Runtime.SnapshotVault(ctx)
	defer clear(archive)
	if !h.owner(access) || !h.enabled() || ctx.Err() != nil {
		writeErr(w, "Vault access changed.", "forbidden", 403)
		return
	}
	if err != nil || !vault.ValidSnapshot(archive) {
		writeErr(w, "Vault could not export a snapshot. Check that it is unsealed and the snapshot is under 16 MiB.", "vault_snapshot_unavailable", 502)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="nexus-vault.snap"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	_, _ = w.Write(archive)
}

type vaultOwnerInput struct {
	Password    string `json:"password"`
	OperationID string `json:"operationId,omitempty"`
	First       string `json:"first,omitempty"`
	Second      string `json:"second,omitempty"`
}

func (h *ManagedVaultHandler) owner(access *auth.Access) bool {
	if access == nil || !access.AuthorizedNow() || !authorization.New(h.DB).All(access.User.ID, "", "settings.manage", "integrations.manage") {
		return false
	}
	var state auth.State
	return h.DB.First(&state, "id=1").Error == nil && state.Mode == "owner" && state.OwnerUserID == access.User.ID
}

func (h *ManagedVaultHandler) enabled() bool {
	return features.Enabled(h.DB, features.Vault, false)
}

func (h *ManagedVaultHandler) proof(w http.ResponseWriter, r *http.Request) (vaultOwnerInput, *auth.Access, bool) {
	w.Header().Set("Cache-Control", "no-store")
	var input vaultOwnerInput
	access, _ := auth.FromContext(r.Context())
	if !h.owner(access) {
		writeErr(w, "The installation owner must approve Vault recovery.", "forbidden", 403)
		return input, access, false
	}
	if !h.enabled() {
		writeErr(w, "Enable Vault in Settings.", "feature_disabled", 409)
		return input, access, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || len(input.Password) > 1024 {
		writeErr(w, "Invalid Vault recovery request.", "bad_request", 400)
		return input, access, false
	}
	if err := h.Sessions.RequirePassword(access, input.Password); err != nil {
		writeErr(w, "Confirm your password and recent MFA.", "step_up_required", 403)
		return input, access, false
	}
	input.Password = ""
	return input, access, true
}

func (h *ManagedVaultHandler) Status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	if !h.owner(access) {
		writeErr(w, "The installation owner manages Vault recovery.", "forbidden", 403)
		return
	}
	var setup models.ManagedVaultSetup
	err := h.DB.WithContext(r.Context()).First(&setup, "id=? AND owner_id=?", h.Installation, access.User.ID).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		writeErr(w, "Vault setup is unavailable.", "vault_setup_unavailable", 503)
		return
	}
	writeJSON(w, map[string]bool{"confirmed": setup.ConfirmedAt != nil}, 200)
}

func (h *ManagedVaultHandler) setup(r *http.Request, owner string) (models.ManagedVaultSetup, error) {
	var setup models.ManagedVaultSetup
	err := h.DB.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
		err := tx.First(&setup, "id=?", h.Installation).Error
		if err == nil {
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		operation := hex.EncodeToString(nonce[:])
		raw := private.Bytes()
		defer clear(raw)
		sealed, err := nexuscrypto.EncryptVaultRecoveryKey(h.Key, h.Installation, operation, raw)
		if err != nil {
			return err
		}
		setup = models.ManagedVaultSetup{
			ID: h.Installation, OperationID: operation, OwnerID: owner,
			PublicKey: private.PublicKey().Bytes(), KeyEnc: sealed,
		}
		return tx.Create(&setup).Error
	})
	return setup, err
}

func (h *ManagedVaultHandler) recovery(r *http.Request, setup models.ManagedVaultSetup, action string) (vault.RecoveryKit, error) {
	raw, err := nexuscrypto.DecryptVaultRecoveryKey(h.Key, setup.ID, setup.OperationID, setup.KeyEnc)
	if err != nil {
		return vault.RecoveryKit{}, err
	}
	defer clear(raw)
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || !bytes.Equal(private.PublicKey().Bytes(), setup.PublicKey) {
		return vault.RecoveryKit{}, toolruntime.ErrUnavailable
	}
	envelope, err := h.Runtime.BootstrapVault(r.Context(), toolruntime.VaultBootstrapRequest{
		Protocol: toolruntime.Protocol, OperationID: setup.OperationID, PublicKey: setup.PublicKey, Action: action,
	})
	if err != nil {
		return vault.RecoveryKit{}, err
	}
	return vault.OpenRecoveryKit(vault.BootstrapIdentity{Installation: setup.ID, Operation: setup.OperationID}, private, envelope)
}

func (h *ManagedVaultHandler) Bootstrap(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.proof(w, r)
	if !ok {
		return
	}
	if input.OperationID != "" || input.First != "" || input.Second != "" {
		writeErr(w, "Invalid Vault setup request.", "bad_request", 400)
		return
	}
	setup, err := h.setup(r, access.User.ID)
	if err != nil || setup.OwnerID != access.User.ID || !h.owner(access) || !h.enabled() {
		writeErr(w, "Vault setup is unavailable.", "vault_setup_unavailable", 503)
		return
	}
	if setup.ConfirmedAt != nil {
		writeErr(w, "Use your saved recovery file.", "vault_recovery_confirmed", 409)
		return
	}
	kit, err := h.recovery(r, setup, "initialize")
	if err != nil || !h.owner(access) || !h.enabled() {
		writeErr(w, "Setup is unconfirmed. Keep the existing Vault storage and try recovery.", "vault_setup_unconfirmed", 503)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_recovery", setup.ID)
	writeJSON(w, map[string]any{
		"operationId": setup.OperationID,
		"recovery":    map[string]any{"keys_base64": kit.Shares},
	}, 200)
}

func (h *ManagedVaultHandler) ConfirmRecovery(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.proof(w, r)
	if !ok {
		return
	}
	var setup models.ManagedVaultSetup
	if input.First != "" || input.Second != "" ||
		h.DB.First(&setup, "id=? AND operation_id=? AND owner_id=?", h.Installation, input.OperationID, access.User.ID).Error != nil {
		writeErr(w, "Choose the current Vault recovery file.", "vault_setup_conflict", 409)
		return
	}
	if setup.ConfirmedAt != nil {
		w.WriteHeader(204)
		return
	}
	kit, err := h.recovery(r, setup, "recover")
	if err != nil || !h.owner(access) || !h.enabled() {
		writeErr(w, "Vault recovery material could not be confirmed.", "vault_setup_unconfirmed", 503)
		return
	}
	err = h.Runtime.CompleteVaultSetup(r.Context(), toolruntime.VaultCompleteRequest{
		OperationID: setup.OperationID, RootToken: kit.RootToken,
		VaultUnsealRequest: toolruntime.VaultUnsealRequest{
			Protocol: toolruntime.Protocol, First: kit.Shares[0], Second: kit.Shares[1],
		},
	})
	if err != nil || !h.owner(access) || !h.enabled() {
		writeErr(w, "Vault setup could not be confirmed. Refresh and retry.", "vault_setup_unconfirmed", 503)
		return
	}
	updated := h.DB.WithContext(r.Context()).Model(&models.ManagedVaultSetup{}).
		Where("id=? AND operation_id=? AND owner_id=? AND confirmed_at IS NULL", setup.ID, setup.OperationID, access.User.ID).
		Updates(map[string]any{"key_enc": "", "confirmed_at": time.Now().UTC()})
	if updated.Error != nil || updated.RowsAffected != 1 {
		writeErr(w, "Vault recovery status changed. Refresh and check it.", "vault_setup_conflict", 409)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault_recovery", setup.ID)
	w.WriteHeader(204)
}

func (h *ManagedVaultHandler) Unseal(w http.ResponseWriter, r *http.Request) {
	input, access, ok := h.proof(w, r)
	if !ok {
		return
	}
	var setup models.ManagedVaultSetup
	if input.OperationID != "" || h.DB.First(&setup, "id=? AND owner_id=? AND confirmed_at IS NOT NULL", h.Installation, access.User.ID).Error != nil || !h.owner(access) {
		writeErr(w, "Save and confirm the recovery file first.", "vault_recovery_required", 409)
		return
	}
	if err := h.Runtime.UnsealVault(r.Context(), input.First, input.Second); err != nil {
		writeErr(w, "Vault did not confirm unseal. Check your shares and refresh Vault status.", "vault_unseal_unconfirmed", 503)
		return
	}
	if !h.owner(access) || !h.enabled() {
		writeErr(w, "Vault access revoked.", "forbidden", 403)
		return
	}
	audit.MarkResource(r.Context(), "managed_vault", h.Installation)
	w.WriteHeader(204)
}

func (h *ManagedVaultHandler) KV(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		access, _ := auth.FromContext(r.Context())
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		stopWatching := auth.WatchAccess(r, cancel)
		defer stopWatching()
		allowed := func() bool {
			return access != nil && access.CheckAuthorization != nil && access.AuthorizedNow() &&
				access.CheckAuthorization() && h.enabled() && ctx.Err() == nil
		}
		if !allowed() {
			writeErr(w, "Vault access is unavailable.", "forbidden", 403)
			return
		}
		var input struct {
			Path     string `json:"path"`
			Version  *int   `json:"version,omitempty"`
			DataJSON string `json:"dataJson,omitempty"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 150000))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid Vault secret request.", "bad_request", 400)
			return
		}
		data := json.RawMessage(input.DataJSON)
		defer clear(data)
		if err := vault.ValidateManagedKV(action, input.Path, input.Version, data); err != nil {
			writeErr(w, err.Error(), "bad_request", 400)
			return
		}
		digest := sha256.Sum256([]byte(h.Installation + "/" + input.Path))
		audit.MarkResource(r.Context(), "managed_vault_kv", hex.EncodeToString(digest[:]))
		if !allowed() {
			writeErr(w, "Vault access changed.", "forbidden", 403)
			return
		}
		result, err := h.Runtime.VaultKV(ctx, toolruntime.VaultKVRequest{
			Protocol: toolruntime.Protocol, Action: action, Path: input.Path, Version: input.Version, Data: data,
		})
		defer clear(result.Data)
		afterWrite := func() {
			audit.MarkRemoteUnknown(r.Context())
			writeErr(w, "The write is unconfirmed. Read its version before trying again.", "remote_unknown", 502)
		}
		if !allowed() {
			if action == "write" {
				afterWrite()
			} else {
				writeErr(w, "Vault access changed.", "forbidden", 403)
			}
			return
		}
		switch {
		case errors.Is(err, vault.ErrNotFound):
			writeErr(w, "The Vault secret was not found.", "vault_not_found", 404)
		case errors.Is(err, vault.ErrConflict):
			writeErr(w, "Refresh the secret version before writing again.", "vault_conflict", 409)
		case errors.Is(err, toolruntime.ErrVaultRestorePending):
			writeErr(w, "Review the Vault restore before writing secrets.", "vault_restore_pending", 409)
		case errors.Is(err, vault.ErrDenied):
			writeErr(w, "Vault denied this operation.", "vault_denied", 403)
		case err != nil:
			if action == "write" {
				afterWrite()
			} else {
				writeErr(w, "Vault is unavailable.", "vault_unavailable", 502)
			}
		default:
			writeJSON(w, vaultKVResponse(result, action), 200)
		}
	}
}
