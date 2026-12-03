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
