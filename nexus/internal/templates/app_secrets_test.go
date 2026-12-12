package templates

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/db"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
)

type fixtureAppVault func(toolruntime.VaultKVRequest) (vault.KVResult, error)

func (f fixtureAppVault) VaultKV(_ context.Context, request toolruntime.VaultKVRequest) (vault.KVResult, error) {
	return f(request)
}

func TestAppVaultGrantBindsAppFieldAndVersionAndRechecksRevocation(t *testing.T) {
	database, err := db.Init(filepath.Join(t.TempDir(), "fixture.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	vaultID := strings.Repeat("a", 32)
	if err := database.Exec(`UPDATE tool_settings SET revision=1,overrides='{"vault":true}' WHERE id=1`).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&models.ManagedVaultSetup{ID: vaultID, OperationID: strings.Repeat("b", 32), OwnerID: "owner", PublicKey: make([]byte, 32), CreatedAt: now, ConfirmedAt: &now}).Error; err != nil {
		t.Fatal(err)
	}
	grant := appSecretGrant{ID: "fixture-grant", AppID: "one", VaultID: vaultID, Path: "fixtures/database", Field: "password", Version: 4, CreatedAt: now}
	if err := database.Create(&grant).Error; err != nil {
		t.Fatal(err)
	}
	reads := 0
	h := &Handler{db: database, managedVault: true, vaultClient: fixtureAppVault(func(request toolruntime.VaultKVRequest) (vault.KVResult, error) {
		reads++
		if request.Path != grant.Path || request.Version == nil || *request.Version != grant.Version {
			t.Fatal("wrong Vault reference")
		}
		if reads == 2 {
			if err := database.Model(&grant).Update("revoked_at", now).Error; err != nil {
				t.Fatal(err)
			}
		}
		return vault.KVResult{Data: []byte(`{"password":"fixture-value","other":"other-fixture"}`), Metadata: &vault.KVMetadata{Version: 4}}, nil
	})}
	if value, err := h.readAppGrant(t.Context(), "two", grant.ID); value != "" || err == nil || reads != 0 {
		t.Fatal("a different app reused the grant")
	}
	if value, err := h.readAppGrant(t.Context(), "one", grant.ID); value != "fixture-value" || err != nil || reads != 1 {
		t.Fatal("the selected field was unavailable", err)
	}
	if value, err := h.readAppGrant(t.Context(), "one", grant.ID); value != "" || err == nil || reads != 2 {
		t.Fatal("the in-flight revocation was ignored")
	}
	if value, err := h.readAppGrant(t.Context(), "one", grant.ID); value != "" || err == nil || reads != 2 {
		t.Fatal("the revoked grant reached Vault")
	}
}
