package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"golang.org/x/crypto/ssh"
)

func TestWorkloadRelayCertificateIdentifiesItsCA(t *testing.T) {
	now := time.Now()
	identity, err := IssueWorkloadIdentity(strings.Repeat("a", 32), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Clear()
	pair, err := identity.ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	trust, _ := pem.Decode(identity.Trust)
	if trust == nil {
		t.Fatal("the workload CA was not issued")
	}
	ca, err := x509.ParseCertificate(trust.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.AuthorityKeyId) == 0 || !bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId) {
		t.Fatal("the workload certificate lacks the authority key ID needed by strict TLS clients")
	}
}

func TestWorkloadRelayOverDisposableSSH(t *testing.T) {
	address := os.Getenv("NEXUS_DISPOSABLE_SSH_ADDR")
	if address == "" {
		t.Skip("run scripts/ssh_lab.py")
	}
	ip, portText, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(ip) == nil || !net.ParseIP(ip).IsLoopback() {
		t.Fatal("an owned loopback fixture is required")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal("invalid fixture port")
	}
	keyPath := os.Getenv("NEXUS_DISPOSABLE_KEY_FILE")
	if !strings.HasPrefix(filepath.Clean(keyPath), "/tmp/nexus-ssh-lab-") {
		t.Fatal("a generated fixture key is required")
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal("the generated fixture key is unavailable")
	}
	defer clear(key)
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(os.Getenv("NEXUS_DISPOSABLE_HOST_KEY")))
	if err != nil {
		t.Fatal("the disposable host key is unavailable")
	}
	id := os.Getenv("NEXUS_DISPOSABLE_NONCE")
	socket := WorkloadSocket(id)
	if socket == "" {
		t.Fatal("the fixture identity is unavailable")
	}
	cfg := nexusssh.ServerConfig{ID: id, Host: ip, Port: port, User: "root", PrivKey: key}
	pin := ssh.FingerprintSHA256(hostKey)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	remote, err := nexusssh.DialPinned(ctx, cfg, pin)
	if err != nil {
		t.Fatal("cannot connect to the pinned fixture")
	}
	defer remote.Close()
	run := func(command string, input io.Reader) (string, error) {
		return nexusssh.Run(ctx, remote, command, input, 8*time.Second)
	}
	if marker, err := run("cat /nexus-disposable-fixture", nil); err != nil || marker != id {
		t.Fatal("target lacks disposable ownership proof")
	}
	if wrong, err := nexusssh.DialPinned(ctx, cfg, "SHA256:fixture-different-host"); err == nil {
		wrong.Close()
		t.Fatal("connector accepted a changed host key")
	}
	now := time.Now()
	credentials, err := IssueWorkloadIdentity(id, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal("could not generate the disposable workload credentials")
	}
	defer credentials.Clear()
	server, err := credentials.ServerTLS()
	if err != nil {
		t.Fatal("the issued relay identity is invalid")
	}
	peer, err := credentials.PeerFingerprint()
	if err != nil {
		t.Fatal("the issued workload identity is invalid")
	}
	directory := filepath.Dir(socket)
	if _, err := run("umask 077; mkdir -p -- "+directory, nil); err != nil {
		t.Fatal("could not prepare the disposable socket directory")
	}
	for _, file := range []struct {
		name  string
		bytes []byte
	}{
		{"server.pem", credentials.Trust},
		{"client.pem", credentials.ClientCert},
		{"client-key.pem", credentials.ClientKey},
	} {
		_, err := run("umask 077; cat > "+directory+"/"+file.name, bytes.NewReader(file.bytes))
		if err != nil {
			t.Fatal("could not prepare the disposable identity files")
		}
	}
	var enabled atomic.Bool
	enabled.Store(true)
	done := make(chan error, 1)
	go func() {
		done <- ServeWorkload(ctx, cfg, pin, id, server, func(context.Context) (WorkloadGrant, error) {
			if !enabled.Load() {
				return WorkloadGrant{}, ErrDenied
			}
			return WorkloadGrant{Path: "workload/config", ClientCertificate: peer, ExpiresAt: now.Add(time.Hour)}, nil
		}, func(_ context.Context, path string) (KVResult, error) {
			if path != "workload/config" {
				return KVResult{}, ErrDenied
			}
			return KVResult{Data: json.RawMessage(`{"color":"blue"}`), Metadata: &KVMetadata{Version: 1}}, nil
		}, nil)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the disposable relay remained open after cancellation")
		}
	})
	if _, err := run("for attempt in $(seq 1 50); do [ -S "+socket+" ] && exit 0; sleep 0.1; done; exit 1", nil); err != nil {
		t.Fatal("the private forwarded socket did not appear")
	}
	bridge, err := nexusssh.OpenSession(ctx, remote)
	if err != nil {
		t.Fatal("could not start the disposable workload bridge")
	}
	defer bridge.Close()
	if err := nexusssh.SessionRequest(ctx, bridge, func() error {
		return bridge.Start("exec /fixture-vault-bridge " + id + " 18200")
	}); err != nil {
		t.Fatal("could not start the disposable workload bridge")
	}
	listeners, err := run(`for attempt in $(seq 1 50); do
  if ss -H -ltn 'sport = :18200' | grep -qw '127.0.0.1:18200'; then
    exec ss -H -ltn 'sport = :18200'
  fi
  sleep 0.1
done
exit 1`, nil)
	if fields := strings.Fields(listeners); err != nil || len(fields) != 5 || fields[3] != "127.0.0.1:18200" {
		t.Fatal("the bridge did not bind only to loopback")
	}
	curl := "curl --fail --silent --show-error --max-time 4 --cacert " + directory + "/server.pem "
	identity := "--cert " + directory + "/client.pem --key " + directory + "/client-key.pem "
	route := "https://127.0.0.1:18200/v1/nexus/data/workload/config"
	if _, err := run(curl+route, nil); err == nil {
		t.Fatal("the socket accepted a process without its workload credential")
	}
	if output, err := run(curl+identity+route, nil); err != nil || !strings.Contains(output, `"color":"blue"`) {
		t.Fatalf("the disposable workload could not read its scoped secret: %v, %.200s", err, output)
	}
	if _, err := run(curl+identity+route+"?version=1", nil); err == nil {
		t.Fatal("the remote workload requested an unapproved historical version")
	}
	enabled.Store(false)
	if _, err := run(curl+identity+route, nil); err == nil {
		t.Fatal("the remote workload retained access after revocation")
	}
	t.Log("Private OpenSSH forwarding, workload identity, exact Vault path and revocation passed.")
}

func TestWorkloadRelayRechecksAuthorizationAfterReading(t *testing.T) {
	id := strings.Repeat("d", 32)
	now := time.Now()
	identity, err := IssueWorkloadIdentity(id, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Clear()
	serverTLS, err := identity.ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	first, err := tls.X509KeyPair(identity.ClientCert, identity.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, private, err := IssueWorkloadClient(id, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	second, err := tls.X509KeyPair(cert, private)
	if err != nil {
		t.Fatal(err)
	}
	const path = "fixture/attached"
	var current atomic.Pointer[WorkloadGrant]
	current.Store(&WorkloadGrant{Path: path, ClientCertificate: sha256.Sum256(first.Certificate[0]), ExpiresAt: time.Now().Add(time.Hour)})
	var calls atomic.Int32
	var blocked atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	relay, err := NewWorkloadServer(serverTLS, func(context.Context) (WorkloadGrant, error) {
		if grant := current.Load(); grant != nil {
			return *grant, nil
		}
		return WorkloadGrant{}, ErrDenied
	}, func(ctx context.Context, selected string) (KVResult, error) {
		calls.Add(1)
		if selected != path {
			t.Error("an unapproved path reached Vault")
			return KVResult{}, ErrDenied
		}
		if blocked.Load() {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return KVResult{}, ctx.Err()
			}
		}
		return KVResult{Data: json.RawMessage(`{"marker":"disposable"}`), Metadata: &KVMetadata{Version: 3}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	relay.ErrorLog = log.New(io.Discard, "", 0)
	server := httptest.NewUnstartedServer(relay.Handler)
	_ = server.Listener.Close()
	pathName := filepath.Join(t.TempDir(), "vault.sock")
	listener, err := net.Listen("unix", pathName)
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.Config, server.TLS = relay, relay.TLSConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	bridge, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	bridgeDone := make(chan error, 1)
	go func() { bridgeDone <- serveWorkloadBridge(ctx, bridge, pathName) }()
	t.Cleanup(func() {
		cancel()
		if err := <-bridgeDone; err != nil {
			t.Error(err)
		}
	})
	newClient := func(clientIdentity tls.Certificate) *http.Client {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(identity.Trust) {
			t.Fatal("the generated workload trust could not be loaded")
		}
		client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientIdentity}},
		}}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	firstClient, secondClient := newClient(first), newClient(second)
	get := func(client *http.Client, route string) (int, []byte, error) {
		response, err := client.Get("https://" + bridge.Addr().String() + route)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return response.StatusCode, body, err
	}
	route := "/v1/nexus/data/" + path
	if _, _, err := get(secondClient, route); err == nil {
		t.Fatal("an unrelated certificate completed the TLS handshake")
	}
	for _, other := range []string{"/v1/sys/health", "/v1/nexus/data/fixture/another", route + "?version=1", "/v1/nexus/data/fixture/%61ttached"} {
		if status, _, err := get(firstClient, other); err != nil || status != http.StatusNotFound {
			t.Fatalf("unapproved path returned %d, %v", status, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("an unapproved request reached storage")
	}
	if status, body, err := get(firstClient, route); err != nil || status != http.StatusOK || !bytes.Contains(body, []byte(`"marker":"disposable"`)) {
		t.Fatal("the approved identity could not read its secret", err)
	}
	blocked.Store(true)
	finished := make(chan error, 1)
	go func() {
		status, body, err := get(firstClient, route)
		if err == nil && (status != http.StatusForbidden || bytes.Contains(body, []byte("disposable"))) {
			err = ErrConflict
		}
		finished <- err
	}()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("the fixture did not reach the protected read")
	}
	current.Store(&WorkloadGrant{Path: path, ClientCertificate: sha256.Sum256(second.Certificate[0]), ExpiresAt: time.Now().Add(time.Hour)})
	blocked.Store(false)
	close(release)
	if err := <-finished; err != nil {
		t.Fatal("rotation during a request disclosed its in-flight result", err)
	}
	if status, _, err := get(firstClient, route); err != nil || status != http.StatusForbidden {
		t.Fatal("an existing connection bypassed rotation", err)
	}
	if status, _, err := get(secondClient, route); err != nil || status != http.StatusOK {
		t.Fatal("the new identity could not read its approved secret", err)
	}
}
