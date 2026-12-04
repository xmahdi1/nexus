package toolruntime

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/vault"
)

var vaultInstallation = flag.String("runtime-vault-installation", "", "Check the managed Vault lifecycle of a disposable deploy_lab.py installation")

func TestVaultRestoreReceiptRejectsReplayAndStalePredecessor(t *testing.T) {
	path, installation := t.TempDir(), nonce(t)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openReceiptStore(path, installation, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	service := strings.Repeat("a", 64)
	runtime := &DockerRuntime{ctx: t.Context(), store: store, mu: make(chan struct{}, 1), cfg: Installation{ID: installation}}
	runtime.tools.VaultService.ID = service
	if err := store.write(vaultBootstrapFile, vaultBootstrapRecord{
		Installation: installation, Container: service, Operation: nonce(t), Configured: true, Envelope: make([]byte, 80),
	}); err != nil {
		t.Fatal(err)
	}
	archive := []byte{31, 139, 8, 0}
	sum := sha256.Sum256(archive)
	record := vaultRestoreRecord{
		VaultRestoreStatus: VaultRestoreStatus{OperationID: nonce(t), State: "unconfirmed"},
		Installation:       installation, Container: service, Digest: hex.EncodeToString(sum[:]),
	}
	if err := store.write(vaultRestoreFile, record); err != nil {
		t.Fatal(err)
	}
	if status, err := runtime.RestoreVault(t.Context(), record.OperationID, "", archive); err != nil || status != record.VaultRestoreStatus {
		t.Fatalf("uncertain retry did not return the existing receipt: %v", err)
	}
	if _, err := runtime.RestoreVault(t.Context(), record.OperationID, "", append(archive, 1)); !errors.Is(err, ErrInput) {
		t.Fatalf("the operation accepted a different snapshot: %v", err)
	}
	if _, err := runtime.RestoreVault(t.Context(), nonce(t), record.OperationID, archive); !errors.Is(err, ErrUncertain) {
		t.Fatalf("a new operation bypassed unresolved state: %v", err)
	}
	record.State = "reviewed"
	if err := store.write(vaultRestoreFile, record); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RestoreVault(t.Context(), nonce(t), "", archive); !errors.Is(err, ErrUncertain) {
		t.Fatalf("an old request overwrote a newer restore: %v", err)
	}
	if ids, err := store.jobs(); err != nil || len(ids) != 0 {
		t.Fatal("the restore receipt interfered with job admission", err)
	}
}

func TestVaultSetupWaitsBeyondTheOrdinaryHelperDeadline(t *testing.T) {
	listener, path := socket(t)
	op := strings.Repeat("a", 32)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != vaultBootstrapRoute {
			t.Error("unexpected helper route")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		time.Sleep(40 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(vaultBootstrapResponse{Protocol: Protocol, OperationID: op, Envelope: make([]byte, 80)})
	})}
	go server.Serve(listener)
	t.Cleanup(func() { _ = server.Close() })
	client, err := NewClient(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.transport.ResponseHeaderTimeout = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	request := VaultBootstrapRequest{Protocol: Protocol, Action: "initialize", OperationID: op, PublicKey: make([]byte, 32)}
	if ciphertext, err := client.BootstrapVault(ctx, request); err != nil || len(ciphertext) != 80 {
		t.Fatalf("bootstrap lost the delayed receipt: %v", err)
	}
	if client.transport.ResponseHeaderTimeout != 5*time.Millisecond {
		t.Fatal("the setup deadline changed the ordinary helper limit")
	}
}

type rejectingVault struct{ unsealCalls int }

func (*rejectingVault) BootstrapVault(context.Context, VaultBootstrapRequest) ([]byte, error) {
	return nil, ErrUnavailable
}
func (*rejectingVault) CompleteVaultSetup(context.Context, VaultCompleteRequest) error {
	return ErrUnavailable
}
func (*rejectingVault) VaultKV(context.Context, VaultKVRequest) (vault.KVResult, error) {
	return vault.KVResult{}, ErrUnavailable
}
func (*rejectingVault) SnapshotVault(context.Context) ([]byte, error) {
	return nil, ErrUnavailable
}
func (*rejectingVault) RestoreVault(context.Context, string, string, []byte) (VaultRestoreStatus, error) {
	return VaultRestoreStatus{}, ErrUnavailable
}
func (*rejectingVault) VaultRestoreStatus(context.Context, string) (VaultRestoreStatus, error) {
	return VaultRestoreStatus{}, ErrUnavailable
}

func (v *rejectingVault) UnsealVault(_ context.Context, request VaultUnsealRequest) error {
	v.unsealCalls++
	return errors.New(request.First)
}

func TestVaultUnsealBoundaryFollowsTheFixedOperation(t *testing.T) {
	backend := &rejectingVault{}
	server := Server{vault: backend}
	first := strings.Repeat("a", 44)
	second := strings.Repeat("b", 44)
	body := `{"protocol":1,"first":"` + first + `","second":"` + second + `"}`
	for _, test := range []struct {
		suffix string
		body   string
		code   int
	}{
		{"?target=foreign", body, http.StatusNotFound},
		{"", body[:len(body)-1] + `,"url":"https://foreign.invalid"}`, http.StatusBadRequest},
		{"", body, http.StatusServiceUnavailable},
	} {
		request := httptest.NewRequest(http.MethodPost, vaultUnsealRoute+test.suffix, strings.NewReader(test.body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.handle(response, request)
		if response.Code != test.code || strings.Contains(response.Body.String(), first) {
			t.Fatal("Vault unseal boundary disclosed private input or handled an invalid route", response.Code)
		}
	}
	if backend.unsealCalls != 1 {
		t.Fatal("invalid Vault unseal request reached the helper")
	}
}

func TestVaultCertificatesHaveSeparatePurposes(t *testing.T) {
	now := time.Now()
	files, err := generateVaultCertificates(now)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(files.ca) {
		t.Fatal("invalid Vault trust root")
	}
	server, err := tls.X509KeyPair(files.server, files.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := tls.X509KeyPair(files.client, files.clientKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		leaf      *x509.Certificate
		role      x509.ExtKeyUsage
		dns       string
		permitted bool
	}{
		{server.Leaf, x509.ExtKeyUsageServerAuth, vaultTLSName, true},
		{server.Leaf, x509.ExtKeyUsageServerAuth, "outside.invalid", false},
		{server.Leaf, x509.ExtKeyUsageClientAuth, "", false},
		{client.Leaf, x509.ExtKeyUsageClientAuth, "", true},
		{client.Leaf, x509.ExtKeyUsageServerAuth, vaultTLSName, false},
	} {
		_, err := test.leaf.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: now, DNSName: test.dns, KeyUsages: []x509.ExtKeyUsage{test.role},
		})
		if (err == nil) != test.permitted {
			t.Fatal("Vault certificate role did not match its allowed use", test.role, err)
		}
	}
}

func TestInstalledVaultStartsAndStopsOwnedService(t *testing.T) {
	path := *vaultInstallation
	if path == "" {
		t.Skip("requires a disposable installation from deploy_lab.py")
	}
	if filepath.Base(path) != "original" || !strings.HasPrefix(filepath.Base(filepath.Dir(path)), "nexus-deploy-lab-") {
		t.Fatal("disposable installation required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	data, err := os.ReadFile(filepath.Join(path, "runtime", "installation.json"))
	if err != nil {
		t.Fatal("copied installation metadata unavailable", err)
	}
	cfg, err := ReadInstallation(data)
	if err != nil || cfg.VaultDir != filepath.Join(path, "runtime", "vault") {
		t.Fatal("disposable Vault storage unavailable", err)
	}
	client, err := NewClient(filepath.Join(path, "runtime", "socket", "control.sock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	inspect := Request{Protocol: Protocol, Tool: "vault", Action: "inspect"}
	read := func() Status {
		t.Helper()
		status, err := client.Call(ctx, inspect)
		if err != nil {
			t.Fatal("managed helper did not report Vault status", err)
		}
		return status
	}
	if initial := read(); initial.State != "disabled" || initial.Requested {
		t.Fatal("fresh installation started Vault before it was requested", initial)
	}
	mutate := func(action string, revision uint64) {
		t.Helper()
		status, err := client.Call(ctx, Request{
			Protocol: Protocol, Tool: "vault", Action: action, Revision: revision, OperationID: nonce(t),
		})
		if err != nil || status.Revision != revision || status.Reason == "operation_uncertain" || status.Reason == "ownership_conflict" {
			t.Fatal("managed Vault action was not acknowledged", status, err)
		}
	}
	wait := func(state, reason string) {
		t.Helper()
		var observed Status
		for i := 0; i < 80 && ctx.Err() == nil; i++ {
			observed = read()
			if observed.State == state && observed.Reason == reason {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("Vault did not reach the requested state", observed)
	}
	mutate("enable", 1)
	wait("preparing", "uninitialized")
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := VaultBootstrapRequest{Protocol: Protocol, Action: "initialize", OperationID: nonce(t), PublicKey: key.PublicKey().Bytes()}
	envelope, err := client.BootstrapVault(ctx, request)
	request.Action = "recover"
	for i := 0; i < 80 && err != nil && ctx.Err() == nil; i++ {
		time.Sleep(250 * time.Millisecond)
		envelope, err = client.BootstrapVault(ctx, request)
	}
	if err != nil {
		t.Fatal("encrypted bootstrap receipt unavailable", err)
	}
	kit, err := vault.OpenRecoveryKit(vault.BootstrapIdentity{Installation: cfg.ID, Operation: request.OperationID}, key, envelope)
	if err != nil || len(kit.Shares) != 3 || kit.RootToken == "" || bytes.Contains(envelope, []byte(kit.RootToken)) {
		t.Fatal("the fixture did not receive private Vault recovery material", err)
	}
	wait("degraded", "sealed")
	if err := client.CompleteVaultSetup(ctx, VaultCompleteRequest{
		VaultUnsealRequest: VaultUnsealRequest{Protocol: Protocol, First: kit.Shares[0], Second: kit.Shares[1]},
		OperationID:        request.OperationID, RootToken: kit.RootToken,
	}); err != nil {
		t.Fatal("the fixture recovery custodian could not finish Vault setup", err)
	}
	wait("ready", "")
	mutate("disable", 2)
	wait("disabled", "")
	mutate("enable", 3)
	wait("degraded", "sealed")
	recovered, err := client.BootstrapVault(ctx, request)
	if err != nil || !bytes.Equal(recovered, envelope) {
		t.Fatal("Vault restart lost its original recovery receipt", err)
	}
	mutate("disable", 4)
	wait("disabled", "")
}
