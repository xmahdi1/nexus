package inventory

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
)

const tailnetClientFixture = `{
  "BackendState":"Running", "AuthURL":"fixture-enrollment-url", "CurrentTailnet":{"Name":"private-user@example.test","MagicDNSSuffix":"lab.example.test"},
  "Self":{"ID":"node-self","DNSName":"gateway.lab.example.test.","TailscaleIPs":["100.64.1.1"],"Online":true},
  "Peer":{
    "nodekey:fixture-public-key":{"ID":"node-peer","DNSName":"store.lab.example.test.","TailscaleIPs":["100.64.1.9"],"Tags":["tag:storage"],"Online":false,"LastSeen":"2026-07-01T10:20:30Z","CurAddr":"192.0.2.10:12345"},
    "nodekey:fixture-shared":{"ID":"node-hidden","DNSName":"private-shared.example.test.","ShareeNode":true},
    "nodekey:fixture-old":{"ID":"node-old","DNSName":"private-expired.example.test.","InNetworkMap":false}
  },
  "User":{"3":{"LoginName":"private-user@example.test"}}
}`

func TestTailnetControlAndClientEvidence(t *testing.T) {
	ctx := context.Background()
	const actor = authorization.LegacyPrincipal
	const secret, access, headscaleKey = "DisposableOAuthSecret2026", "DisposableAccessToken2026", "DisposableHeadscaleKey2026"
	const cloudNode = `{"id":"50052","hostname":"store","name":"store.lab.example.test","addresses":["100.64.1.9","fd7a:115c:a1e0::9"],"tags":["tag:storage"],"connectedToControl":true,"authorized":true,"lastSeen":"2026-07-02T03:04:05Z","user":"private-user@example.test","machineKey":"mkey:private-fixture"}`
	var stage atomic.Int32
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.RawQuery != "" {
			t.Error("unexpected query")
		}
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("client_id") != "fixture-client" ||
				r.PostForm.Get("client_secret") != secret || r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("scope") != "devices:core:read" {
				t.Error("OAuth request did not use the bounded read scope")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer"}`, access)
		case "/api/v2/tailnet/lab.example.test/devices":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+access {
				t.Error("unexpected Tailscale read")
			}
			switch stage.Load() {
			case 1:
				http.Redirect(w, r, "/unexpected", http.StatusFound)
			case 2:
				io.WriteString(w, `{"devices":[]}`)
			case 3:
				fmt.Fprintf(w, `{"devices":[%s,%s]}`, cloudNode, cloudNode)
			default:
				fmt.Fprintf(w, `{"devices":[%s]}`, cloudNode)
			}
		case "/api/v1/node":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+headscaleKey {
				t.Error("unexpected Headscale read")
			}
			io.WriteString(w, `{"nodes":[{"id":"3","name":"vault","givenName":"vault","online":false,"ipAddresses":["100.64.1.10"],"tags":["tag:secrets"],"expiry":null,"nodeKey":"nodekey:private-fixture"}]}`)
		default:
			t.Error("unexpected tailnet endpoint or redirected request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tlsServer.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw}))
	cloud := tailnetProfile{ID: "cloud-profile", ServerID: "dev", Provider: Tailscale, Address: "api.tailscale.com",
		Port: 443, TLSName: "api.tailscale.com", Tailnet: "lab.example.test", ClientID: "fixture-client"}
	headscale := tailnetProfile{ID: "self-hosted-profile", ServerID: "dev", Provider: Headscale, Address: "192.0.2.5", Port: 443, TLSName: "example.com", CAPEM: ca}
	dial := func(expected string) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, endpoint string) (net.Conn, error) {
			if network != "tcp" || endpoint != expected {
				return nil, fmt.Errorf("unexpected destination %q", endpoint)
			}
			return (&net.Dialer{}).DialContext(ctx, network, tlsServer.Listener.Addr().String())
		}
	}
	cloudClient, err := inventoryHTTPSClient(ca, "example.com", cloud.endpoint(), dial(cloud.endpoint()))
	if err != nil {
		t.Fatal(err)
	}
	s := fixture(t)
	if err := s.DB.Create(&[]tailnetProfile{cloud, headscale}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&Policy{ServerID: "dev", ActorID: actor, TailnetPeers: true, Revision: 1}).Error; err != nil {
		t.Fatal(err)
	}
	s.Adapter = adapterFunc(func(ctx context.Context, _ string) (Observation, error) {
		obs := observation()
		obs.Tailnets = []tailnetObservation{
			readTailnet(ctx, cloud, secret, cloudClient),
			collectTailnet(ctx, headscale, []byte(headscaleKey), dial(headscale.endpoint())),
			collectTailnetClient(tailnetClientFixture, 1),
		}
		return obs, nil
	})
	refresh := func(want string) {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != want {
			t.Fatal(run, err)
		}
	}
	refresh("succeeded")
	root := resourceID("dev", "host", "registered-host")
	mapped, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, FollowIPs: true, Report: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range []string{"store.lab.example.test", "vault", "100.64.1.9", "fd7a:115c:a1e0::9", "tag:storage", "Offline", "Approved"} {
		if !strings.Contains(mapped.Markdown, fact) {
			t.Fatalf("expected %q in tailnet report", fact)
		}
	}
	encoded, err := json.Marshal(mapped)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{secret, access, headscaleKey, "private-user", "private-fixture", "fixture-public-key", "private-shared", "private-expired", "192.0.2.10:12345", "fixture-enrollment-url"} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("export included %q", private)
		}
	}
	for _, link := range mapped.Links {
		if link.Kind == "address_match" {
			t.Fatal("an identical peer IP was treated as matching device identity")
		}
	}
	search, err := s.Search(ctx, actor, SearchOptions{Query: "100.64.1.9", ServerID: "dev", Limit: 20})
	if err != nil || !slices.ContainsFunc(search.Items, func(item SearchItem) bool { return item.Kind == "tailnet_device" }) ||
		!slices.ContainsFunc(search.Items, func(item SearchItem) bool { return item.Kind == "tailnet_peer" }) {
		t.Fatal("search missed distinct devices and peers", search, err)
	}
	state := func(source, kind, expected string) bool {
		t.Helper()
		var count int64
		if err := s.DB.Model(&Resource{}).Where("source=? AND kind=? AND data_state=?", source, kind, expected).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		return count == 1
	}
	stage.Store(1)
	refresh("partial")
	if !state(Tailscale.source(), "tailnet_device", "stale") || !state(Headscale.source(), "tailnet_device", "fresh") {
		t.Fatal("a failed cloud read affected the independent Headscale snapshot")
	}
	stage.Store(3)
	refresh("partial")
	if !state(Tailscale.source(), "tailnet_device", "stale") {
		t.Fatal("a duplicate device reply refreshed the cloud snapshot")
	}
	stage.Store(2)
	refresh("succeeded")
	if !state(Tailscale.source(), "tailnet_device", "retired") || !state(tailnetClientSource, "tailnet_peer", "fresh") {
		t.Fatal("a confirmed empty cloud list failed to retire only its own devices")
	}
	if err := s.DB.Model(&Policy{}).Where("server_id='dev'").Update("revision", 2).Error; err != nil {
		t.Fatal(err)
	}
	refresh("partial")
	if !state(tailnetClientSource, "tailnet_peer", "stale") {
		t.Fatal("a superseded peer policy published facts")
	}
	bad := headscale
	bad.TLSName = "wrong.example.test"
	if result := collectTailnet(ctx, bad, []byte(headscaleKey), dial(headscale.endpoint())); result.Root != nil {
		t.Fatal("an invalid TLS name was accepted")
	}
	cloud.CAPEM = ca
	if result := collectTailnet(ctx, cloud, []byte(secret), dial(cloud.endpoint())); result.Root != nil {
		t.Fatal("Tailscale accepted an alternate trust root")
	}
}

func TestTailnetClientSnapshotBoundaries(t *testing.T) {
	if obs := collectTailnetClient(tailnetClientFixture, 1); obs.Root == nil || len(obs.Devices) != 1 || obs.Devices[0].Details.Status != "Offline" {
		t.Fatal("peer snapshot lost visibility or state", obs)
	}
	for _, invalid := range []string{
		strings.Replace(tailnetClientFixture, `"Running"`, `"NeedsLogin"`, 1),
		strings.Replace(tailnetClientFixture, `"Peer":`, `"UnknownPeers":`, 1),
		strings.Replace(tailnetClientFixture, `"100.64.1.9"`, `"fe80::a%eth0"`, 1),
		strings.Replace(tailnetClientFixture, `"node-peer"`, `"node-self"`, 1),
		strings.TrimSuffix(tailnetClientFixture, "}"),
	} {
		if collectTailnetClient(invalid, 1).Root != nil {
			t.Fatal("invalid or incomplete client status was accepted")
		}
	}
}
