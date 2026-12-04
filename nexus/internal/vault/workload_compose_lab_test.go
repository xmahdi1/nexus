package vault

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"golang.org/x/crypto/ssh"
)

func TestComposeWorkloadLab(t *testing.T) {
	addr := os.Getenv("NEXUS_COMPOSE_FIXTURE_ADDR")
	if addr == "" {
		t.Skip("run scripts/ci/vault_compose_lab.py on a hosted runner")
	}
	host, portText, err := net.SplitHostPort(addr)
	keyFile := filepath.Clean(os.Getenv("NEXUS_COMPOSE_FIXTURE_KEY"))
	id, user := os.Getenv("NEXUS_COMPOSE_FIXTURE_NONCE"), os.Getenv("NEXUS_COMPOSE_FIXTURE_USER")
	if err != nil || host != "127.0.0.1" || WorkloadSocket(id) == "" ||
		!strings.HasPrefix(keyFile, "/tmp/nexus-vault-compose-lab-") ||
		!regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`).MatchString(user) {
		t.Fatal("an owned loopback Compose fixture is required")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal("invalid fixture port")
	}
	private, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal("fixture key is missing")
	}
	defer clear(private)
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(os.Getenv("NEXUS_COMPOSE_FIXTURE_PIN")))
	if err != nil {
		t.Fatal("fixture pin is missing")
	}
	cfg := nexusssh.ServerConfig{ID: id, Host: host, Port: port, User: user, PrivKey: private}
	pin := ssh.FingerprintSHA256(public)
	ctx, cancel := context.WithTimeout(t.Context(), 155*time.Second)
	defer cancel()
	remote, err := nexusssh.DialPinned(ctx, cfg, pin)
	if err != nil {
		t.Fatalf("connect to fixture: %v", err)
	}
	defer remote.Close()
	run := func(command string) (string, error) {
		return nexusssh.Run(ctx, remote, command, nil, 12*time.Second)
	}
	if marker, err := run("cat -- " + filepath.Dir(keyFile) + "/nonce"); err != nil || strings.TrimSpace(marker) != id {
		t.Fatal("fixture ownership mismatch")
	}
	app := "nexus-fixture-" + id
	targets, err := InspectComposeWorkloads(ctx, remote, app)
	if err != nil || len(targets) != 2 || targets[1].Service != "web" || targets[1].Project != app {
		t.Fatalf("could not identify the running fixture apps: %v", err)
	}
	workload := ComposeWorkload{
		ID: id, Application: app, ComposeTarget: targets[1],
		Path: "fixture/config", Port: 18201, Revision: 1,
	}
	now := time.Now()
	expires := now.Add(time.Hour)
	identity, err := IssueWorkloadIdentity(id, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Clear()
	bridgeDir := filepath.Dir(keyFile) + "/"
	stale := workload
	stale.Fingerprint = strings.Repeat("0", 64)
	if err := prepareComposeWorkload(ctx, remote, stale, identity, bridgeDir); err == nil {
		t.Fatal("the Compose adapter accepted a stale service selection")
	}
	if err := prepareComposeWorkload(ctx, remote, workload, identity, bridgeDir); err != nil {
		t.Fatalf("prepare the Compose workload: %v", err)
	}
	if err := PrepareComposeWorkloadSocket(ctx, remote, workload); err != nil {
		t.Fatalf("prepare the private Compose socket: %v", err)
	}
	server, err := identity.ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := identity.PeerFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	relayCtx, stop := context.WithCancel(ctx)
	defer stop()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- ServeComposeWorkload(relayCtx, cfg, pin, id, server, func(context.Context) (WorkloadGrant, error) {
			return WorkloadGrant{Path: workload.Path, ClientCertificate: peer, ExpiresAt: expires}, nil
		}, func(context.Context, string) (KVResult, error) {
			return KVResult{Data: json.RawMessage(`{"color":"blue"}`), Metadata: &KVMetadata{Version: 1}}, nil
		}, func() { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("open the private Compose relay: %v", err)
	case <-ctx.Done():
		t.Fatal("the Compose relay did not open")
	}
	if err := ActivateComposeWorkload(ctx, remote, workload); err != nil {
		t.Fatalf("activate the Compose workload: %v", err)
	}
	path := "/opt/nexus-apps/" + app
	compose := "docker --host unix:///var/run/docker.sock compose --project-directory " + path
	requireAppRead := func() {
		t.Helper()
		output, err := run("for attempt in $(seq 1 25); do " + compose +
			" logs --no-log-prefix web | grep -q '^fixture-vault-read-ok$' && exit 0; sleep 0.3; done; exit 1")
		if err != nil {
			logs, _ := run(compose + " logs --no-log-prefix --tail 4 web")
			t.Fatalf("the app did not read its scoped secret: %v, %.200s %.200s", err, output, logs)
		}
	}
	requireAppRead()
	if _, err := run(compose + " exec -T neighbor python3 -c 'import socket; socket.create_connection((\"web\",18201), timeout=2)'"); err == nil {
		t.Fatal("the connector accepted a connection from another service")
	}
	if _, err := run(compose + " up -d --force-recreate --no-deps --pull never web nexus-vault-" + id); err != nil {
		t.Fatalf("recreate the saved app: %v", err)
	}
	requireAppRead()
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked Compose relay did not stop")
	}
	if err := RemoveComposeWorkload(ctx, remote, workload); err != nil {
		t.Fatalf("remove the Compose workload: %v", err)
	}
	if _, err := run("test -f " + path + "/docker-compose.yml && test ! -e " + path + "/docker-compose.override.yml"); err != nil {
		t.Fatal("cleanup failed to preserve the original Compose file")
	}
	if err := prepareComposeWorkload(ctx, remote, workload, identity, bridgeDir); err == nil {
		t.Fatal("retired Compose workload was recreated")
	}
	t.Log("The saved Compose service read its Vault secret, kept the connection across recreation, and removed only the connection configuration.")
}
