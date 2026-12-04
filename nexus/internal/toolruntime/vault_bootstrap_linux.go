package toolruntime

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"net/http"
	"time"

	"github.com/xmahdi1/nexus/internal/vault"
)

const vaultBootstrapFile = "vault-bootstrap.json"

type vaultBootstrapRecord struct {
	Installation string `json:"installation"`
	Container    string `json:"container"`
	Operation    string `json:"operation"`
	PublicKey    []byte `json:"publicKey"`
	Envelope     []byte `json:"envelope"`
	Configured   bool   `json:"configured,omitempty"`
}

func (r *DockerRuntime) CompleteVaultSetup(ctx context.Context, request VaultCompleteRequest) error {
	if !request.valid() {
		return ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return err
	}
	defer r.unlock()
	record, err := r.recoveryRecord()
	if err != nil || record.Operation != request.OperationID {
		return ErrUnavailable
	}
	if record.Configured {
		return nil
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	setupContext, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	if err := vault.UnsealManaged(setupContext, client, profile, [2]string{request.First, request.Second}); err != nil {
		return err
	}
	active := false
	for i := 0; i < 16 && setupContext.Err() == nil; i++ {
		status, err := vault.Inspect(setupContext, client, profile, "")
		if err == nil && status.Health.Status == http.StatusOK && !status.Health.Sealed && !status.Health.Standby {
			active = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !active {
		return ErrUnavailable
	}
	// A safe retry can find the verified certificate role after a lost
	// acknowledgement. Only the initial setup needs the root token.
	token, err := vault.ManagedControllerToken(setupContext, client, profile)
	if err == nil {
		if err := vault.RevokeVaultToken(setupContext, client, profile, token); err != nil {
			return err
		}
		err = vault.VerifySnapshotCredentials(setupContext, client, profile)
	}
	if err != nil {
		identity := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
		if err := vault.ConfigureManagedController(setupContext, client, profile, identity, request.RootToken); err != nil {
			return err
		}
	}
	if err := vault.RevokeVaultToken(setupContext, client, profile, request.RootToken); err != nil && !errors.Is(err, vault.ErrDenied) {
		return err
	}
	record.Configured = true
	return r.store.write(vaultBootstrapFile, record)
}

func (r *DockerRuntime) recoveryRecord() (vaultBootstrapRecord, error) {
	var record vaultBootstrapRecord
	data, err := r.store.read(vaultBootstrapFile)
	if err != nil || decodeRecord(data, &record) != nil || record.Installation != r.cfg.ID ||
		record.Container != r.tools.VaultService.ID || !operationID.MatchString(record.Operation) ||
		len(record.Envelope) <= 48 || len(record.Envelope) > maxVaultEnvelope {
		return vaultBootstrapRecord{}, ErrUnavailable
	}
	return record, nil
}

func (r *DockerRuntime) BootstrapVault(ctx context.Context, request VaultBootstrapRequest) ([]byte, error) {
	if !request.valid() {
		return nil, ErrInput
	}
	recipient, err := ecdh.X25519().NewPublicKey(request.PublicKey)
	if err != nil {
		return nil, ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return nil, err
	}
	defer r.unlock()
	service := r.tools.VaultService
	if !digest(service.ID) {
		return nil, ErrUnavailable
	}
	data, err := r.store.read(vaultBootstrapFile)
	if err == nil {
		var saved vaultBootstrapRecord
		if decodeRecord(data, &saved) != nil || saved.Installation != r.cfg.ID || saved.Container != service.ID ||
			saved.Operation != request.OperationID || !bytes.Equal(saved.PublicKey, request.PublicKey) {
			return nil, ErrInput
		}
		if len(saved.Envelope) <= 48 || len(saved.Envelope) > maxVaultEnvelope {
			return nil, ErrUncertain
		}
		return saved.Envelope, nil
	}
	if !errors.Is(err, errMissing) || request.Action != "initialize" || !r.tools.Vault.Requested {
		return nil, ErrUnavailable
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return nil, err
	}
	transport := client.Transport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 20 * time.Second
	client.Transport = transport
	client.Timeout = 25 * time.Second
	defer client.CloseIdleConnections()
	id := vault.BootstrapIdentity{Installation: r.cfg.ID, Operation: request.OperationID}
	record := vaultBootstrapRecord{
		Installation: r.cfg.ID, Container: service.ID, Operation: request.OperationID, PublicKey: request.PublicKey,
	}
	reserve := func() error { return r.store.write(vaultBootstrapFile, record) }
	save := func(envelope []byte) error {
		record.Envelope = envelope
		return r.store.write(vaultBootstrapFile, record)
	}
	// Once admitted, give Vault time to finish and journal the result even
	// if the API connection is lost. The helper lifetime still bounds shutdown.
	setupContext, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	if err := vault.InitializeManaged(setupContext, client, profile, id, recipient, reserve, save); err != nil {
		return nil, err
	}
	return record.Envelope, nil
}

func (r *DockerRuntime) UnsealVault(ctx context.Context, request VaultUnsealRequest) error {
	if !request.valid() {
		return ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return err
	}
	defer r.unlock()
	if record, err := r.recoveryRecord(); err != nil || !record.Configured {
		return ErrUnavailable
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return vault.UnsealManaged(ctx, client, profile, [2]string{request.First, request.Second})
}

func (r *DockerRuntime) activeVaultClient(ctx context.Context) (*http.Client, vault.Profile, error) {
	service := r.tools.VaultService
	if !r.tools.Vault.Requested || !digest(service.ID) {
		return nil, vault.Profile{}, ErrUnavailable
	}
	network, err := r.vaultNetwork(ctx)
	if err != nil || network.ID != service.NetworkID {
		return nil, vault.Profile{}, ErrUnavailable
	}
	state, err := r.inspectVault(ctx, service)
	if err != nil || !state.State.Running || state.State.Paused || state.State.Restarting {
		return nil, vault.Profile{}, ErrUnavailable
	}
	return r.vaultClient(network, state)
}

func (r *DockerRuntime) VaultKV(ctx context.Context, request VaultKVRequest) (vault.KVResult, error) {
	var empty vault.KVResult
	if !request.valid() {
		return empty, ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return empty, err
	}
	defer r.unlock()
	if record, err := r.recoveryRecord(); err != nil || !record.Configured {
		return empty, ErrUnavailable
	}
	if request.Action == "write" {
		restore, err := r.vaultRestoreRecord()
		if err != nil {
			return empty, err
		}
		if restore.State == "submitted" || restore.State == "unconfirmed" {
			return empty, ErrVaultRestorePending
		}
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return empty, err
	}
	defer client.CloseIdleConnections()
	token, err := vault.ManagedControllerToken(ctx, client, profile)
	if err != nil {
		return empty, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(r.ctx, 2*time.Second)
		defer cancel()
		_ = vault.RevokeVaultToken(cleanup, client, profile, token)
	}()
	input := vault.KVRequest{
		Token: token, Mount: vault.ManagedSecretMount, Path: request.Path,
		Version: request.Version, Data: request.Data,
	}
	return vault.KV(ctx, client, profile, request.Action, input, func() bool { return ctx.Err() == nil })
}

func (r *DockerRuntime) SnapshotVault(ctx context.Context) ([]byte, error) {
	if err := r.lock(ctx); err != nil {
		return nil, err
	}
	defer r.unlock()
	if record, err := r.recoveryRecord(); err != nil || !record.Configured {
		return nil, ErrUnavailable
	}
	client, profile, err := r.activeVaultClient(ctx)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return vault.ManagedSnapshot(ctx, client, profile)
}
