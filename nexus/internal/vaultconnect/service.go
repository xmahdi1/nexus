package vaultconnect

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
	"gorm.io/gorm"
)

var (
	ErrInput       = errors.New("select a pinned Linux server, a workload and a Vault secret")
	ErrConflict    = errors.New("the workload already has an active connection")
	ErrUnavailable = errors.New("the workload connection is unavailable")
)

const maxConnections = 32

type Service struct {
	db      *gorm.DB
	key     []byte
	runtime *toolruntime.Client
	ctx     context.Context
	mu      sync.Mutex
	relays  map[string]*relay
	changes map[string]bool
}

type relay struct {
	cancel   context.CancelFunc
	opened   chan struct{}
	done     chan struct{}
	revision int
}

func New(ctx context.Context, db *gorm.DB, key []byte, runtime *toolruntime.Client) *Service {
	return &Service{
		ctx: ctx, db: db, key: key, runtime: runtime,
		relays: make(map[string]*relay), changes: make(map[string]bool),
	}
}

func (s *Service) begin(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changes[id] {
		return false
	}
	s.changes[id] = true
	return true
}

func (s *Service) finish(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.changes, id)
}

func (s *Service) Get(ctx context.Context, id string) (models.ManagedVaultConnection, error) {
	var row models.ManagedVaultConnection
	err := s.db.WithContext(ctx).Omit("identity_enc", "client_pin", "host_key").First(&row, "id=?", id).Error
	return row, err
}

func (s *Service) List(ctx context.Context) ([]models.ManagedVaultConnection, error) {
	var rows []models.ManagedVaultConnection
	err := s.db.WithContext(ctx).Omit("identity_enc", "client_pin", "host_key").
		Order("revoked_at IS NOT NULL, created_at DESC, id").Limit(100).Find(&rows).Error
	return rows, err
}

func (s *Service) Connected(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if handle := s.relays[id]; handle != nil {
		select {
		case <-handle.opened:
			return true
		default:
		}
	}
	return false
}

// Run reopens established connection sockets after a controller restart or
// temporary disconnect. Workload installation and restart are explicit actions.
func (s *Service) Run() {
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		defer s.stopAll()
		for {
			s.reconcile()
			select {
			case <-ticker.C:
			case <-s.ctx.Done():
				return
			}
		}
	}()
}

func (s *Service) reconcile() {
	if !s.enabled() {
		s.stopAll()
		return
	}
	var rows []models.ManagedVaultConnection
	if s.db.WithContext(s.ctx).Where("state='ready' AND revoked_at IS NULL AND expires_at > ?", time.Now().UTC()).
		Limit(maxConnections).Find(&rows).Error != nil {
		return
	}
	for _, row := range rows {
		s.start(row)
	}
}

func (s *Service) enabled() bool {
	return s.ctx.Err() == nil && features.Enabled(s.db, features.Vault, false)
}

func (s *Service) AttachNative(ctx context.Context, serverID, unit, path string, allowed func() bool) (models.ManagedVaultConnection, error) {
	return s.attach(ctx, models.ManagedVaultConnection{
		ServerID: serverID, WorkloadKind: "systemd", Workload: unit, Path: path,
	}, allowed)
}

func (s *Service) attach(ctx context.Context, row models.ManagedVaultConnection, allowed func() bool) (models.ManagedVaultConnection, error) {
	if !s.enabled() || allowed == nil || !allowed() {
		return row, ErrUnavailable
	}
	var host models.Server
	if s.db.WithContext(ctx).First(&host, "id=?", row.ServerID).Error != nil || host.KnownHostKey == "" {
		return row, ErrInput
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return row, ErrUnavailable
	}
	id := hex.EncodeToString(nonce[:])
	port := 20000 + ((int(nonce[0])<<8)|int(nonce[1]))%20000
	row.ID, row.Port, row.Revision = id, port, 1
	if !s.validWorkload(ctx, row) {
		return row, ErrInput
	}
	now := time.Now().UTC()
	expires := now.AddDate(0, 3, 0)
	identity, err := vault.IssueWorkloadIdentity(id, now, expires)
	if err != nil {
		return row, ErrUnavailable
	}
	defer identity.Clear()
	sealed, pin, err := s.sealIdentity(id, row.ServerID, identity)
	if err != nil {
		return row, ErrUnavailable
	}
	row.HostKey, row.ClientPin, row.IdentityEnc = host.KnownHostKey, pin[:], sealed
	row.State, row.ExpiresAt = "preparing", expires
	if !allowed() || ctx.Err() != nil {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	if !s.begin(id) {
		return models.ManagedVaultConnection{}, ErrConflict
	}
	defer s.finish(id)
	if err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var count int64
		if row.ComposeAppID != "" {
			if err := tx.Model(&models.DeployedApp{}).
				Where("id=? AND server_id=? AND status <> 'removing' AND NOT EXISTS (SELECT 1 FROM app_config_revisions WHERE app_id=? AND state='pending')",
					row.ComposeAppID, row.ServerID, row.ComposeAppID).Count(&count).Error; err != nil || count != 1 {
				return ErrConflict
			}
		}
		if err := tx.Model(&models.ManagedVaultConnection{}).Where("revoked_at IS NULL").Count(&count).Error; err != nil {
			return err
		}
		if count >= maxConnections {
			return errors.New("revoke a connection before adding another")
		}
		result := tx.Exec(`INSERT INTO managed_vault_connections
			(id, server_id, workload_kind, workload, path, host_key, port, client_pin, identity_enc, revision, state, expires_at, created_at, updated_at, compose_app_id, compose_target)
			VALUES (?,?,?,?,?,?,?,?,?,1,'preparing',?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?,?)
			ON CONFLICT DO NOTHING`,
			row.ID, row.ServerID, row.WorkloadKind, row.Workload, row.Path, row.HostKey, row.Port, row.ClientPin, row.IdentityEnc, row.ExpiresAt,
			row.ComposeAppID, row.ComposeTarget)
		if result.Error == nil && result.RowsAffected == 0 {
			return ErrConflict
		}
		return result.Error
	}); err != nil {
		return models.ManagedVaultConnection{}, err
	}
	row, err = s.apply(ctx, row, identity, allowed)
	row.IdentityEnc, row.HostKey, row.ClientPin = "", "", nil
	return row, err
}

func (s *Service) apply(ctx context.Context, row models.ManagedVaultConnection, identity vault.WorkloadIdentity, allowed func() bool) (models.ManagedVaultConnection, error) {
	ready := false
	defer func() {
		if !ready {
			s.stop(row.ID)
			_ = s.db.Model(&models.ManagedVaultConnection{}).Where("id=? AND revision=? AND revoked_at IS NULL", row.ID, row.Revision).
				Update("state", "degraded").Error
		}
	}()
	workload, err := s.workload(ctx, row)
	if err != nil {
		return row, err
	}
	client, err := s.connect(ctx, row)
	if err != nil {
		return row, ErrUnavailable
	}
	defer client.Close()
	if !allowed() || !s.current(ctx, row) {
		return row, ErrUnavailable
	}
	if err := workload.prepare(ctx, client, identity); err != nil {
		return row, err
	}
	handle := s.start(row)
	if handle == nil {
		return row, ErrUnavailable
	}
	select {
	case <-handle.opened:
	case <-handle.done:
		return row, errors.New("the target did not open its private Vault socket")
	case <-ctx.Done():
		return row, ErrUnavailable
	}
	if !allowed() || !s.enabled() || !s.current(ctx, row) {
		return row, ErrUnavailable
	}
	if err := workload.activate(ctx, client); err != nil {
		return row, err
	}
	updated := s.db.WithContext(ctx).Model(&models.ManagedVaultConnection{}).
		Where("id=? AND revision=? AND revoked_at IS NULL", row.ID, row.Revision).Update("state", "ready")
	if updated.Error != nil || updated.RowsAffected != 1 || !allowed() {
		return row, ErrUnavailable
	}
	ready, row.State = true, "ready"
	return row, nil
}

func (s *Service) Rotate(ctx context.Context, id string, revision int, allowed func() bool) (models.ManagedVaultConnection, error) {
	var row models.ManagedVaultConnection
	if !s.begin(id) {
		return row, ErrConflict
	}
	defer s.finish(id)
	if !s.enabled() || allowed == nil || !allowed() || s.db.WithContext(ctx).
		First(&row, "id=? AND revision=? AND revoked_at IS NULL", id, revision).Error != nil {
		return models.ManagedVaultConnection{}, ErrConflict
	}
	material, err := nexuscrypto.DecryptVaultWorkload(s.key, row.ID, row.ServerID, row.IdentityEnc)
	if err != nil {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	var identity vault.WorkloadIdentity
	err = json.Unmarshal(material, &identity)
	clear(material)
	defer identity.Clear()
	if err != nil {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	now := time.Now().UTC()
	expires := now.AddDate(0, 3, 0)
	serverTLS, err := identity.ServerTLS()
	if err != nil {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(serverTLS.Certificate[0])
	if err != nil {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	clear(identity.ClientKey)
	if leaf.NotAfter.Before(expires) || len(leaf.AuthorityKeyId) == 0 {
		identity.Clear()
		identity, err = vault.IssueWorkloadIdentity(id, now, expires)
	} else {
		identity.ClientCert, identity.ClientKey, err = vault.IssueWorkloadClient(id, now, expires)
	}
	if err != nil {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	sealed, pin, err := s.sealIdentity(id, row.ServerID, identity)
	if err != nil || !allowed() {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	updated := s.db.WithContext(ctx).Model(&models.ManagedVaultConnection{}).
		Where("id=? AND revision=? AND revoked_at IS NULL", id, revision).
		Updates(map[string]any{"revision": revision + 1, "state": "preparing", "identity_enc": sealed, "client_pin": pin[:], "expires_at": expires})
	if updated.Error != nil || updated.RowsAffected != 1 {
		return models.ManagedVaultConnection{}, ErrConflict
	}
	row.IdentityEnc, row.ClientPin, row.ExpiresAt, row.Revision, row.State = sealed, pin[:], expires, revision+1, "preparing"
	if done := s.stop(id); done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return models.ManagedVaultConnection{}, ErrUnavailable
		}
	}
	row, err = s.apply(ctx, row, identity, allowed)
	row.IdentityEnc, row.HostKey, row.ClientPin = "", "", nil
	return row, err
}

func (s *Service) Revoke(ctx context.Context, id string) error {
	updated := s.db.WithContext(ctx).Model(&models.ManagedVaultConnection{}).Where("id=? AND revoked_at IS NULL", id).
		Updates(map[string]any{"state": "revoked", "identity_enc": "", "revoked_at": time.Now().UTC()})
	if updated.Error != nil {
		return updated.Error
	}
	s.stop(id)
	return nil
}

func (s *Service) RemoveRevoked(ctx context.Context, id string, allowed func() bool) error {
	if !s.begin(id) {
		return ErrConflict
	}
	defer s.finish(id)
	var row models.ManagedVaultConnection
	if allowed == nil || !allowed() || s.db.WithContext(ctx).First(&row, "id=? AND revoked_at IS NOT NULL", id).Error != nil {
		return ErrUnavailable
	}
	if row.RemovedAt != nil {
		return nil
	}
	client, err := s.connect(ctx, row)
	if err != nil {
		return err
	}
	defer client.Close()
	if !allowed() {
		return ErrUnavailable
	}
	workload, err := s.workload(ctx, row)
	if err != nil {
		return err
	}
	if err := workload.remove(ctx, client); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Model(&row).Update("removed_at", time.Now().UTC()).Error
}

func nativeWorkload(row models.ManagedVaultConnection) vault.NativeWorkload {
	return vault.NativeWorkload{ID: row.ID, Unit: row.Workload, Path: row.Path, Port: row.Port, Revision: row.Revision}
}

func (s *Service) sealIdentity(id, server string, identity vault.WorkloadIdentity) (string, [32]byte, error) {
	pin, err := identity.PeerFingerprint()
	if err != nil {
		return "", pin, err
	}
	data, err := json.Marshal(identity)
	if err != nil {
		return "", pin, err
	}
	defer clear(data)
	sealed, err := nexuscrypto.EncryptVaultWorkload(s.key, id, server, data)
	return sealed, pin, err
}
