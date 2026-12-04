package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
)

func TestManagedVaultOwnerRecovery(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "admin", "global", "")
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "runtime.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	client, err := toolruntime.NewClient(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	installation := strings.Repeat("a", 32)
	kit := vault.RecoveryKit{RootToken: "disposable-owner-fixture"}
	for i := range 3 {
		kit.Shares = append(kit.Shares, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 32)))
	}
	var revision atomic.Uint64
	var bootstrapCalls, completeCalls, unsealCalls atomic.Int32
	var kvCalls atomic.Int32
	helper := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/component":
			var request toolruntime.Request
			if json.NewDecoder(r.Body).Decode(&request) != nil {
				t.Error("invalid feature request")
				w.WriteHeader(400)
				return
			}
			status := toolruntime.Status{State: "disabled"}
			if request.Tool == "vault" && request.Action == "enable" {
				revision.Store(request.Revision)
			}
			if request.Tool == "vault" && revision.Load() != 0 {
				status = toolruntime.Status{Revision: revision.Load(), Requested: true, State: "preparing", Reason: "uninitialized"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "operationId": request.OperationID, "status": status})
		case "/v1/vault/bootstrap":
			var request toolruntime.VaultBootstrapRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil {
				t.Error("invalid bootstrap request")
				w.WriteHeader(400)
				return
			}
			var persisted models.ManagedVaultSetup
			if database.First(&persisted, "id=?", installation).Error != nil ||
				persisted.KeyEnc == "" || persisted.OperationID != request.OperationID || !bytes.Equal(persisted.PublicKey, request.PublicKey) {
				t.Error("bootstrap dispatched before committing its recovery recipient")
				w.WriteHeader(400)
				return
			}
			recipient, err := ecdh.X25519().NewPublicKey(request.PublicKey)
			if err != nil {
				t.Error("invalid fixture recipient")
				w.WriteHeader(400)
				return
			}
			public, _ := hpke.NewDHKEMPublicKey(recipient)
			identity, _ := hex.DecodeString(installation + request.OperationID)
			data, _ := json.Marshal(kit)
			envelope, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), append([]byte("nexus:vault-recovery:v1\x00"), identity...), data)
			clear(data)
			if err != nil {
				t.Error("could not seal the fixture recovery kit")
				w.WriteHeader(400)
				return
			}
			bootstrapCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "operationId": request.OperationID, "envelope": envelope})
		case "/v1/vault/complete":
			var request toolruntime.VaultCompleteRequest
			var setup models.ManagedVaultSetup
			if json.NewDecoder(r.Body).Decode(&request) != nil ||
				database.First(&setup, "id=?", installation).Error != nil ||
				setup.OperationID != request.OperationID || setup.KeyEnc == "" ||
				request.RootToken != kit.RootToken || request.First != kit.Shares[0] || request.Second != kit.Shares[1] {
				t.Error("Vault setup completion lost its private bootstrap material")
				w.WriteHeader(400)
				return
			}
			completeCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "configured": true})
		case "/v1/vault/unseal":
			var request toolruntime.VaultUnsealRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.First != kit.Shares[0] || request.Second != kit.Shares[1] {
				t.Error("the unseal request did not carry its two shares")
				w.WriteHeader(400)
				return
			}
			unsealCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "unsealed": true})
		case "/v1/vault/kv":
			var request toolruntime.VaultKVRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.Action != "write" ||
				request.Path != "fixture/key" || request.Version == nil || *request.Version != 0 {
				t.Error("invalid managed Vault secret operation")
				w.WriteHeader(400)
				return
			}
			kvCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "result": vault.KVResult{
				Metadata: &vault.KVMetadata{Version: 1},
			}})
		default:
			w.WriteHeader(404)
		}
	})}
	go helper.Serve(listener)
	t.Cleanup(func() { _ = helper.Shutdown(context.Background()) })

	cfg := &config.Config{EncryptionKey: bytes.Repeat([]byte{9}, 32)}
	router := NewRouterWithManagedTools(database, cfg, nil, nil, nil, client, toolruntime.Installation{
		ID: installation, VaultDir: "/fixture/runtime/vault",
	})
	request := func(method, path, body string, status int) string {
		t.Helper()
		result := policyRequest(router, cookie, method, path, body)
		if result.Code != status {
			t.Fatalf("%s %s returned %d, want %d", method, path, result.Code, status)
		}
		return result.Body.String()
	}
	const proof = `{"password":"RBAC fixture password"}`
	request("POST", "/api/vault/setup", proof, 409)
	var settings features.State
	if err := json.Unmarshal([]byte(request("GET", "/api/settings/tools", "", 200)), &settings); err != nil {
		t.Fatal(err)
	}
	request("PUT", "/api/settings/tools/vault", fmt.Sprintf(`{"revision":%d,"enabled":true}`, settings.Revision), 200)
	request("POST", "/api/vault/setup", `{"password":"incorrect fixture password"}`, 403)
	if bootstrapCalls.Load() != 0 {
		t.Fatal("an unapproved setup reached the helper")
	}
	var result struct {
		OperationID string
		Recovery    vault.RecoveryKit
	}
	recovery := request("POST", "/api/vault/setup", proof, 200)
	if err := json.Unmarshal([]byte(recovery), &result); err != nil ||
		result.OperationID == "" || len(result.Recovery.Shares) != 3 || strings.Contains(recovery, kit.RootToken) {
		t.Fatal("owner did not receive the fixture recovery material")
	}
	request("POST", "/api/vault/recovery-confirm", fmt.Sprintf(`{"password":"RBAC fixture password","operationId":%q}`, result.OperationID), 204)
	var setup models.ManagedVaultSetup
	if err := database.First(&setup, "id=?", installation).Error; err != nil || setup.KeyEnc != "" || setup.ConfirmedAt == nil {
		t.Fatal("confirmed recovery still had a private recipient")
	}
	status := request("GET", "/api/vault/setup", "", 200)
	if strings.Contains(status, kit.RootToken) || !strings.Contains(status, `"confirmed":true`) {
		t.Fatal("status disclosed recovery material or lost custody confirmation")
	}
	request("POST", "/api/vault/unseal", fmt.Sprintf(`{"password":"RBAC fixture password","first":%q,"second":%q}`, kit.Shares[0], kit.Shares[1]), 204)
	request("POST", "/api/vault/kv/read", `{"path":"fixture/key"}`, 403)
	request("POST", "/api/vault/kv/write", `{"path":"fixture/key","mount":"foreign","version":0,"dataJson":"{}"}`, 400)
	request("POST", "/api/vault/kv/write", `{"path":"fixture/key","version":0,"dataJson":"{}"}`, 200)
	if bootstrapCalls.Load() != 2 || completeCalls.Load() != 1 || unsealCalls.Load() != 1 {
		t.Fatal("Vault recovery replayed or dispatched an unauthorized operation")
	}
	if kvCalls.Load() != 1 {
		t.Fatal("an unauthorized secret operation reached the helper")
	}
}
