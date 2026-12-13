package inventory

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestProxmoxClusterUsesOneVerifiedEndpointAndStableGuestIdentity(t *testing.T) {
	const tokenID = "nexus@pve!fixture"
	raw := make([]byte, 16)
	rand.Read(raw)
	secret := fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
	last := len(secret) - 1
	escaped := secret[:last] + fmt.Sprintf(`\u%04x`, secret[last])
	if strings.Contains(escaped, secret) {
		t.Fatal("fixture must exercise the decoded credential check")
	}
	token := "PVEAPIToken=" + tokenID + "=" + secret
	var mu sync.Mutex
	var calls []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.URL.RequestURI())
		mu.Unlock()
		if r.Method != "GET" || r.Header.Get("Authorization") != token || r.URL.Path != "/api2/json/cluster/resources" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		switch r.URL.Query().Get("type") {
		case "node":
			fmt.Fprint(w, `{"data":[{"type":"node","node":"pve-one","status":"online","maxcpu":12},{"type":"node","node":"pve-two","status":"offline"}]}`)
		case "vm":
			fmt.Fprint(w, `{"data":[{"type":"qemu","node":"pve-two","vmid":200,"status":"running","name":"media","uid":"abcdefghijklmnopqrst","rtime":1760000000123},{"type":"lxc","node":"pve-one","vmid":201,"status":"running","name":"`+escaped+`"},{"type":"lxc","node":"pve-two","vmid":202,"status":"running","name":"legacy","uid":{"invalid":true},"rtime":false}]}`)
		case "storage":
			http.Redirect(w, r, "/redirect-forbidden", http.StatusFound)
		default:
			http.Error(w, "unexpected filter", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	profile := proxmoxProfile{ID: "test-profile", TLSName: "example.com", Cluster: true, CAPEM: string(ca)}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "127.0.0.1:8006" {
			return nil, fmt.Errorf("unexpected dial destination %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	result := collectProxmox(context.Background(), profile, []byte(token), dial)
	if !result.Complete["proxmox-node"] || result.Complete["proxmox-storage"] || result.Complete["proxmox-lxc"] || len(result.Resources) != 4 {
		t.Fatal("cluster visibility or redaction failed", result)
	}
	guest := result.Resources[2]
	if guest.Node != "pve-two" || guest.GuestID != 200 || guest.Name != "media" ||
		guest.GuestUID != "abcdefghijklmnopqrst" || guest.GuestRegistrationMS != 1760000000123 {
		t.Fatal("missing scoped guest", guest)
	}
	if legacy := result.Resources[3]; legacy.GuestID != 202 || legacy.GuestUID != "" || legacy.GuestRegistrationMS != 0 {
		t.Fatal("malformed registration affected guest inventory", legacy)
	}
	moved := guest
	moved.Node = "pve-one"
	if guest.key() != moved.key() {
		t.Fatal("guest identity changed on migration")
	}
	profile.TLSName = "untrusted.example.test"
	rejected := collectProxmox(context.Background(), profile, []byte(token), dial)
	if len(rejected.Resources) != 0 {
		t.Fatal("wrong TLS identity accepted", rejected)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"/api2/json/cluster/resources?type=node", "/api2/json/cluster/resources?type=vm", "/api2/json/cluster/resources?type=storage"}
	if !slices.Equal(calls, want) || strings.Contains(strings.Join(calls, " "), secret) {
		t.Fatal("unexpected cluster requests", calls)
	}
}
