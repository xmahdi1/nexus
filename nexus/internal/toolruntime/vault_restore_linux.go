package toolruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/xmahdi1/nexus/internal/vault"
)

const vaultRestoreFile = "vault-restore.json"

type vaultRestoreRecord struct {
	VaultRestoreStatus
	Installation string `json:"installation"`
	Container    string `json:"container"`
	Digest       string `json:"digest"`
}

func (r *DockerRuntime) vaultRestoreRecord() (vaultRestoreRecord, error) {
	data, err := r.store.read(vaultRestoreFile)
	if errors.Is(err, errMissing) {
		return vaultRestoreRecord{VaultRestoreStatus: VaultRestoreStatus{State: "idle"}}, nil
	}
	var record vaultRestoreRecord
	if err != nil || decodeRecord(data, &record) != nil || !record.VaultRestoreStatus.valid() ||
		record.State == "idle" || record.Installation != r.cfg.ID || record.Container != r.tools.VaultService.ID || !digest(record.Digest) {
		return vaultRestoreRecord{}, ErrUnavailable
	}
	return record, nil
}

func (r *DockerRuntime) VaultRestoreStatus(ctx context.Context, reviewed string) (VaultRestoreStatus, error) {
	if err := r.lock(ctx); err != nil {
		return VaultRestoreStatus{}, err
	}
	defer r.unlock()
	record, err := r.vaultRestoreRecord()
	if err != nil || reviewed == "" {
		return record.VaultRestoreStatus, err
	}
	if record.OperationID != reviewed || (record.State != "submitted" && record.State != "unconfirmed" && record.State != "reviewed") {
		return VaultRestoreStatus{}, ErrInput
	}
	if record.State == "reviewed" {
		return record.VaultRestoreStatus, nil
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return VaultRestoreStatus{}, err
	}
	defer client.CloseIdleConnections()
	observed, err := vault.Inspect(ctx, client, profile, "")
	if err != nil || observed.Health.Status != http.StatusOK || observed.Health.Sealed || observed.Health.Standby {
		return VaultRestoreStatus{}, ErrUnavailable
	}
	token, err := vault.ManagedControllerToken(ctx, client, profile)
	if err != nil {
		return VaultRestoreStatus{}, err
	}
	if err := vault.RevokeVaultToken(ctx, client, profile, token); err != nil {
		return VaultRestoreStatus{}, err
	}
	record.State = "reviewed"
	if err := r.store.write(vaultRestoreFile, record); err != nil {
		return VaultRestoreStatus{}, err
	}
	return record.VaultRestoreStatus, nil
}

func (r *DockerRuntime) RestoreVault(ctx context.Context, operation, expectedPrevious string, archive []byte) (VaultRestoreStatus, error) {
	if !ValidVaultRestoreOperation(operation, expectedPrevious) || !vault.ValidSnapshot(archive) {
		return VaultRestoreStatus{}, ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return VaultRestoreStatus{}, err
	}
	defer r.unlock()
	if bootstrap, err := r.recoveryRecord(); err != nil || !bootstrap.Configured {
		return VaultRestoreStatus{}, ErrUnavailable
	}
	previous, err := r.vaultRestoreRecord()
	if err != nil {
		return VaultRestoreStatus{}, err
	}
	sum := sha256.Sum256(archive)
	archiveDigest := hex.EncodeToString(sum[:])
	if previous.OperationID == operation {
		if archiveDigest != previous.Digest {
			return VaultRestoreStatus{}, ErrInput
		}
		return previous.VaultRestoreStatus, nil
	}
	if previous.OperationID != expectedPrevious || previous.State == "submitted" || previous.State == "unconfirmed" {
		return VaultRestoreStatus{}, ErrUncertain
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return VaultRestoreStatus{}, err
	}
	defer client.CloseIdleConnections()
	status, err := vault.Inspect(ctx, client, profile, "")
	if err != nil || status.Health.Status != http.StatusOK || status.Health.Sealed || status.Health.Standby || ctx.Err() != nil {
		return VaultRestoreStatus{}, ErrUnavailable
	}
	record := vaultRestoreRecord{
		VaultRestoreStatus: VaultRestoreStatus{OperationID: operation, State: "unconfirmed"},
		Installation:       r.cfg.ID, Container: r.tools.VaultService.ID, Digest: archiveDigest,
	}
	if err := r.store.write(vaultRestoreFile, record); err != nil {
		return VaultRestoreStatus{}, err
	}
	transport := client.Transport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 20 * time.Second
	client.Transport = transport
	client.Timeout = 23 * time.Second
	// An interrupted browser response must leave a durable inspection receipt.
	apply, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	err = vault.RestoreManagedSnapshot(apply, client, profile, archive)
	switch {
	case err == nil:
		record.State = "submitted"
	case errors.Is(err, vault.ErrInvalidAdmin), errors.Is(err, vault.ErrDenied):
		record.State = "rejected"
	}
	if err := r.store.write(vaultRestoreFile, record); err != nil {
		return VaultRestoreStatus{}, ErrUncertain
	}
	return record.VaultRestoreStatus, nil
}
