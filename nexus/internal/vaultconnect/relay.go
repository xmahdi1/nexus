package vaultconnect

import (
	"context"
	"encoding/json"
	"time"

	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
	"golang.org/x/crypto/ssh"
)

func (s *Service) start(row models.ManagedVaultConnection) *relay {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(s.ctx, row) {
		return nil
	}
	if handle := s.relays[row.ID]; handle != nil {
		if handle.revision != row.Revision {
			return nil
		}
		return handle
	}
	ctx, cancel := context.WithDeadline(s.ctx, row.ExpiresAt)
	handle := &relay{cancel: cancel, opened: make(chan struct{}), done: make(chan struct{}), revision: row.Revision}
	s.relays[row.ID] = handle
	go func() {
		defer func() {
			cancel()
			s.mu.Lock()
			delete(s.relays, row.ID)
			close(handle.done)
			s.mu.Unlock()
		}()
		s.serve(ctx, row, handle)
	}()
	return handle
}

func (s *Service) stop(id string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if handle := s.relays[id]; handle != nil {
		handle.cancel()
		return handle.done
	}
	return nil
}

func (s *Service) stopAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, handle := range s.relays {
		handle.cancel()
	}
}

func (s *Service) current(ctx context.Context, row models.ManagedVaultConnection) bool {
	var count int64
	return s.enabled() && ctx.Err() == nil && s.db.WithContext(ctx).Model(&models.ManagedVaultConnection{}).
		Where(`id=? AND revision=? AND revoked_at IS NULL AND expires_at > ? AND state IN ('preparing','ready')
			AND (workload_kind='systemd' OR EXISTS (
				SELECT 1 FROM deployed_apps WHERE deployed_apps.id=managed_vault_connections.compose_app_id
				AND deployed_apps.server_id=managed_vault_connections.server_id
			))`, row.ID, row.Revision, time.Now().UTC()).
		Count(&count).Error == nil && count == 1
}

func (s *Service) target(ctx context.Context, row models.ManagedVaultConnection) (nexusssh.ServerConfig, error) {
	var host models.Server
	if row.HostKey == "" || s.db.WithContext(ctx).First(&host, "id=?", row.ServerID).Error != nil || host.KnownHostKey != row.HostKey {
		return nexusssh.ServerConfig{}, ErrInput
	}
	key, err := nexuscrypto.Decrypt(s.key, host.PrivateKeyEnc)
	if err != nil {
		return nexusssh.ServerConfig{}, ErrUnavailable
	}
	return nexusssh.ServerConfig{ID: host.ID, Host: host.Host, Port: host.Port, User: host.Username, PrivKey: key}, nil
}

func (s *Service) connect(ctx context.Context, row models.ManagedVaultConnection) (*ssh.Client, error) {
	target, err := s.target(ctx, row)
	if err != nil {
		return nil, err
	}
	defer clear(target.PrivKey)
	return nexusssh.DialPinned(ctx, target, row.HostKey)
}

func (s *Service) serve(ctx context.Context, row models.ManagedVaultConnection, handle *relay) {
	if !s.current(ctx, row) {
		return
	}
	workload, err := s.workload(ctx, row)
	if err != nil {
		return
	}
	material, err := nexuscrypto.DecryptVaultWorkload(s.key, row.ID, row.ServerID, row.IdentityEnc)
	if err != nil {
		return
	}
	var identity vault.WorkloadIdentity
	err = json.Unmarshal(material, &identity)
	clear(material)
	if err != nil {
		return
	}
	serverTLS, err := identity.ServerTLS()
	identity.Clear()
	if err != nil {
		return
	}
	target, err := s.target(ctx, row)
	if err != nil {
		return
	}
	defer clear(target.PrivKey)
	control, err := nexusssh.DialPinned(ctx, target, row.HostKey)
	if err != nil {
		return
	}
	err = workload.socket(ctx, control)
	_ = control.Close()
	if err != nil || len(row.ClientPin) != 32 {
		return
	}
	grant := vault.WorkloadGrant{Path: row.Path, ClientCertificate: [32]byte(row.ClientPin), ExpiresAt: row.ExpiresAt.UTC()}
	load := func(ctx context.Context) (vault.WorkloadGrant, error) {
		var count int64
		if !s.current(ctx, row) || s.db.WithContext(ctx).Model(&models.Server{}).
			Where("id=? AND known_host_key=? AND host=? AND port=? AND username=?", target.ID, row.HostKey, target.Host, target.Port, target.User).
			Count(&count).Error != nil || count != 1 {
			return vault.WorkloadGrant{}, vault.ErrDenied
		}
		return grant, nil
	}
	read := func(ctx context.Context, path string) (vault.KVResult, error) {
		return s.runtime.VaultKV(ctx, toolruntime.VaultKVRequest{Protocol: toolruntime.Protocol, Action: "read", Path: path})
	}
	serve := vault.ServeWorkload
	if workload.compose != nil {
		serve = vault.ServeComposeWorkload
	}
	_ = serve(ctx, target, row.HostKey, row.ID, serverTLS, load, read, func() {
		clear(target.PrivKey)
		close(handle.opened)
	})
}
