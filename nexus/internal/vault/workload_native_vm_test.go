package vault

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"golang.org/x/crypto/ssh"
)

func TestNativeWorkloadVM(t *testing.T) {
	addr := os.Getenv("NEXUS_SUPERVISION_SSH")
	if addr == "" {
		t.Skip("run scripts/supervision_lab.py --suite vault-workload")
	}
	host, portText, err := net.SplitHostPort(addr)
	id := os.Getenv("NEXUS_SUPERVISION_NONCE")
	keyFile := os.Getenv("NEXUS_SUPERVISION_KEY")
	if err != nil || host != "127.0.0.1" || WorkloadSocket(id) == "" ||
		!strings.HasPrefix(filepath.Clean(keyFile), "/tmp/nexus-supervision-lab-") {
		t.Fatal("an owned loopback fixture is required")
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
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(os.Getenv("NEXUS_SUPERVISION_HOST_KEY")))
	if err != nil {
		t.Fatal("fixture pin is missing")
	}
	cfg := nexusssh.ServerConfig{ID: id, Host: host, Port: port, User: "root", PrivKey: private}
	pin := ssh.FingerprintSHA256(public)
	ctx, cancel := context.WithTimeout(t.Context(), 155*time.Second)
	defer cancel()
	remote, err := nexusssh.DialPinned(ctx, cfg, pin)
	if err != nil {
		t.Fatalf("connect to fixture: %v", err)
	}
	defer remote.Close()
	run := func(command string, input io.Reader) (string, error) {
		return nexusssh.Run(ctx, remote, command, input, 15*time.Second)
	}
	if marker, err := run("cat /nexus-fixture-nonce", nil); err != nil || strings.TrimSpace(marker) != id {
		t.Fatal("fixture ownership mismatch")
	}

	if _, err := run(`set -eu
useradd --system --no-create-home nexusfixture
cat > /usr/local/bin/nexus-fixture-vault.py <<'PY'
import json
import os
import ssl
import time
import urllib.request
from pathlib import Path

while True:
    if "VAULT_ADDR" in os.environ:
        try:
            tls = ssl.create_default_context(cafile=os.environ["VAULT_CACERT"])
            tls.load_cert_chain(os.environ["VAULT_CLIENT_CERT"], os.environ["VAULT_CLIENT_KEY"])
            with urllib.request.urlopen(os.environ["VAULT_ADDR"] + "/v1/" + os.environ["VAULT_SECRET_PATH"],
                                        timeout=2, context=tls) as response:
                marker = json.load(response)["data"]["data"]["color"]
                Path("/run/nexus-fixture-vault/read").write_text(f"{marker}:{os.getpid()}")
        except (OSError, ValueError):
            pass
    time.sleep(0.5)
PY
mkdir -p /etc/systemd/system/nexus-test-app.service.d
printf '[Service]\nEnvironment=FIXTURE=yes\n' > /etc/systemd/system/nexus-test-app.service.d/10-fixture.conf
cat > /etc/systemd/system/nexus-test-app.service <<'UNIT'
[Service]
User=nexusfixture
RuntimeDirectory=nexus-fixture-vault
ExecStart=/usr/bin/python3 -I /usr/local/bin/nexus-fixture-vault.py
UNIT
systemctl daemon-reload
systemctl start nexus-test-app.service`, nil); err != nil {
		t.Fatalf("prepare fixture service: %v", err)
	}
	workload := NativeWorkload{ID: id, Unit: "nexus-test-app.service", Path: "fixture/config", Port: 18201, Revision: 1}
	root := "/var/lib/nexus-vault/" + id
	bridgeDir := filepath.Dir(keyFile) + "/"
	now, expires := time.Now(), time.Now().Add(time.Hour)
	identity, err := IssueWorkloadIdentity(id, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Clear()

	open := func() func() {
		t.Helper()
		if err := PrepareNativeWorkloadSocket(ctx, remote, workload); err != nil {
			t.Fatalf("prepare fixture socket: %v", err)
		}
		serverTLS, err := identity.ServerTLS()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := identity.PeerFingerprint()
		if err != nil {
			t.Fatal(err)
		}
		relayCtx, stop := context.WithCancel(ctx)
		done, ready := make(chan error, 1), make(chan struct{})
		go func() {
			done <- ServeWorkload(relayCtx, cfg, pin, id, serverTLS, func(context.Context) (WorkloadGrant, error) {
				return WorkloadGrant{Path: "fixture/config", ClientCertificate: peer, ExpiresAt: expires}, nil
			}, func(context.Context, string) (KVResult, error) {
				return KVResult{Data: json.RawMessage(`{"color":"blue"}`), Metadata: &KVMetadata{Version: 1}}, nil
			}, func() { close(ready) })
		}()
		select {
		case <-ready:
		case err := <-done:
			stop()
			t.Fatalf("open fixture SSH relay: %v", err)
		case <-ctx.Done():
			stop()
			t.Fatal("timed out waiting for fixture relay")
		}
		return func() {
			stop()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("fixture relay did not stop")
			}
		}
	}
	requireRead := func() string {
		t.Helper()
		result, err := run(`for attempt in $(seq 1 50); do
  if grep -q '^blue:[0-9][0-9]*$' /run/nexus-fixture-vault/read 2>/dev/null; then
    exec cat /run/nexus-fixture-vault/read
  fi
  sleep 0.2
done
exit 1`, nil)
		if err != nil {
			t.Fatalf("service did not read its scoped secret: %v", err)
		}
		return result
	}
	if err := prepareNativeWorkload(ctx, remote, workload, identity, bridgeDir); err != nil {
		t.Fatalf("prepare fixture workload: %v", err)
	}
	if output, err := run("stat -c '%U %a' "+root+"/app/client-key.pem", nil); err != nil || strings.TrimSpace(output) != "nexusfixture 600" {
		t.Fatal("workload key is not private to its service account")
	}
	stop := open()
	if err := ActivateNativeWorkload(ctx, remote, workload); err != nil {
		stop()
		t.Fatalf("activate fixture workload: %v", err)
	}
	original := requireRead()
	if err := ActivateNativeWorkload(ctx, remote, workload); err != nil || requireRead() != original {
		stop()
		t.Fatal("confirmed revision was restarted twice")
	}
	stop()

	// Rotate the client identity under the same server trust.
	workload.Revision++
	clear(identity.ClientKey)
	identity.ClientCert, identity.ClientKey, err = IssueWorkloadClient(id, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareNativeWorkload(ctx, remote, workload, identity, bridgeDir); err != nil {
		t.Fatalf("prepare rotated fixture workload: %v", err)
	}
	stop = open()
	if err := ActivateNativeWorkload(ctx, remote, workload); err != nil {
		stop()
		t.Fatalf("activate rotated fixture workload: %v", err)
	}
	if requireRead() == original {
		stop()
		t.Fatal("rotated credentials did not restart the service")
	}
	stop()
	if err := RemoveNativeWorkload(ctx, remote, workload); err != nil {
		t.Fatalf("remove fixture workload: %v", err)
	}
	if _, err := run("test ! -e "+root+"/app/client-key.pem && test ! -e /etc/systemd/system/nexus-test-app.service.d/90-nexus-vault-"+id+".conf && test -f /etc/systemd/system/nexus-test-app.service.d/10-fixture.conf", nil); err != nil {
		t.Fatal("cleanup failed to remove only owned configuration")
	}
	if err := prepareNativeWorkload(ctx, remote, workload, identity, bridgeDir); err == nil {
		t.Fatal("retired workload was recreated")
	}
	t.Log("The real systemd service read through its private connector, rotated without repeating a restart, and removed only Nexus-owned state.")
}
