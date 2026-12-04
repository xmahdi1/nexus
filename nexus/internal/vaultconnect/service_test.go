package vaultconnect

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/db"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/vault"
)

func TestOfflineRevocationInvalidatesGrantAndErasesIdentity(t *testing.T) {
	ctx := t.Context()
	key := bytes.Repeat([]byte{7}, 32)
	database, err := db.Init(filepath.Join(t.TempDir(), "nexus.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := database.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	state, err := features.Read(database, nil)
	if err != nil || features.Update(database, state.Revision, features.Vault, true, "fixture-owner") != nil {
		t.Fatal("could not enable Vault")
	}
	service := New(ctx, database, key, nil)
	id, now := strings.Repeat("a", 32), time.Now().UTC()
	identity, err := vault.IssueWorkloadIdentity(id, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Clear()
	sealed, pin, err := service.sealIdentity(id, "offline-host", identity)
	if err != nil {
		t.Fatal(err)
	}
	row := models.ManagedVaultConnection{
		ID: id, ServerID: "offline-host", WorkloadKind: "systemd", Workload: "fixture.service",
		Path: "fixture/config", Port: 18392, HostKey: "fixture-pin", ClientPin: pin[:], IdentityEnc: sealed,
		Revision: 1, State: "ready", ExpiresAt: now.Add(time.Hour),
	}
	if err := database.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	if !service.current(ctx, row) {
		t.Fatal("fixture grant was not active")
	}
	expired := row
	expired.Revision++
	if service.current(ctx, expired) {
		t.Fatal("unknown revision authorized")
	}
	if err := service.Revoke(ctx, id); err != nil || service.current(ctx, row) {
		t.Fatalf("offline revocation failed: %v", err)
	}
	var persisted models.ManagedVaultConnection
	if err := database.First(&persisted, "id=?", id).Error; err != nil || persisted.IdentityEnc != "" ||
		persisted.RevokedAt == nil || persisted.RemovedAt != nil {
		t.Fatal("revocation retained key material or incorrectly reported remote cleanup")
	}
	if err := service.RemoveRevoked(ctx, id, func() bool { return true }); err == nil {
		t.Fatal("unreachable host was reported as cleaned up")
	}
	if _, err := service.RotateNative(ctx, id, row.Revision, func() bool { return true }); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoked grant can be rotated: %v", err)
	}
}
