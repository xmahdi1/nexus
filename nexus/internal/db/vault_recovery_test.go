package db

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestRecoverySnapshotKeepsVaultConnectionsInactive(t *testing.T) {
	root := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	source := filepath.Join(root, "source.db")
	database, err := Init(source, key)
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := database.DB()
	defer conn.Close()
	id := strings.Repeat("a", 32)
	sealed, err := nexuscrypto.EncryptVaultWorkload(key, id, "fixture", []byte("fixture custody"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	row := models.ManagedVaultConnection{
		ID: id, ServerID: "fixture", HostKey: "fixture-pin", WorkloadKind: "systemd", Workload: "fixture.service",
		Path: "fixture/config", Port: 18392, ClientPin: make([]byte, 32), IdentityEnc: sealed,
		Revision: 3, State: "ready", ExpiresAt: now.Add(time.Hour),
	}
	if err := database.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "recovery.db")
	if err := RecoverySnapshot(source, destination, key); err != nil {
		t.Fatal(err)
	}
	recovered, err := Init(destination, key)
	if err != nil {
		t.Fatal(err)
	}
	recoveredConn, _ := recovered.DB()
	defer recoveredConn.Close()
	var copy, original models.ManagedVaultConnection
	if err := recovered.First(&copy, "id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.First(&original, "id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	if copy.State != "degraded" || original.State != "ready" || copy.Revision != original.Revision ||
		copy.IdentityEnc != original.IdentityEnc || copy.Path != original.Path || copy.RevokedAt != nil {
		t.Fatal("recovery retained relay authority or changed saved connection details")
	}
}
