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
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestOPNsenseDiscoveryThroughPinnedEndpoint(t *testing.T) {
	ctx := context.Background()
	const actor = authorization.LegacyPrincipal
	apiKey, secret := strings.Repeat("K", 32), strings.Repeat("S", 32)
	var routesDenied, echoCredential atomic.Bool
	var requests, dnsReads atomic.Int32
	var keaStage, keaReads atomic.Int32
	var dnsmasqStage, dnsmasqReads atomic.Int32
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		key, password, ok := r.BasicAuth()
		if !ok || key != apiKey || password != secret || r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Error("collector sent an unexpected request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/api/interfaces/overview/interfaces_info":
			fmt.Fprint(w, `{"total":2,"rows":[{"device":"vtnet0","identifier":"lan","status":"up",
				"ipv4":[{"ipaddr":"192.0.2.1/24"}],"ipv6":[{"ipaddr":"2001:db8::1/64"}]},
				{"device":"lo0","identifier":"","ipv4":{"not":"an assigned interface"}}]}`)
		case "/api/diagnostics/interface/get_routes":
			if routesDenied.Load() {
				http.Redirect(w, r, "/unexpected", http.StatusFound)
				return
			}
			io.WriteString(w, `[{"proto":"ipv4","destination":"192.0.2/24","gateway":"link#1","netif":"vtnet0"},
				{"proto":"ipv6","destination":"default","gateway":"fe80::1%vtnet0","netif":"vtnet0"}]`)
		case "/api/unbound/settings/search_host_override":
			dnsReads.Add(1)
			if echoCredential.Load() {
				// Use an escaped byte so the test exercises the decoded-field filter.
				fmt.Fprintf(w, `{"total":1,"rows":[{"hostname":"\u0053%s","domain":"test","rr":"A","enabled":"1","server":"192.0.2.22"}]}`, secret[1:])
				return
			}
			fmt.Fprint(w, `{"total":3,"rows":[{"hostname":"media","domain":"example.test","rr":"A","enabled":"1","server":"192.0.2.22"},
				{"hostname":"disabled","domain":"example.test","rr":"A","enabled":"0","server":"192.0.2.23"},
				{"hostname":"dkim","domain":"example.test","rr":"TXT","enabled":"1","txtdata":"PRIVATE-TEXT"}]}`)
		case "/api/kea/leases4/search":
			keaReads.Add(1)
			switch keaStage.Load() {
			case 1:
				io.WriteString(w, `{"current":1,"rowCount":0,"total":0,"rows":[],"stats":{"total":0}}`)
			case 2:
				fmt.Fprintf(w, `{"current":1,"rowCount":1,"total":1,"stats":{"total":1},"rows":[{"address":"192.0.2.45","expire":%d,"state":3}]}`, expires.Unix())
			default:
				fmt.Fprintf(w, `{"current":1,"rowCount":3,"total":3,"stats":{"total":3},"rows":[
					{"address":"192.0.2.45","expire":%d,"state":0,"hostname":"private-client.example.test","hwaddr":"02:51:6e:11:50:01","client_id":"private-client-id"},
					{"address":"192.0.2.46","expire":%d,"state":0},
					{"address":"192.0.2.47","expire":%d,"state":1}]}`, expires.Unix(), expires.Add(-2*time.Hour).Unix(), expires.Unix())
			}
		case "/api/kea/leases6/search":
			keaReads.Add(1)
			if keaStage.Load() == 2 {
				fmt.Fprintf(w, `{"current":1,"rowCount":1,"total":2,"stats":{"total":2},"rows":[{"address":"2001:db8:20::125","expire":%d,"type":"IA_NA","state":0}]}`, expires.Unix())
				return
			}
			fmt.Fprintf(w, `{"current":1,"rowCount":2,"total":2,"stats":{"total":2},"rows":[
				{"address":"2001:db8:20::123","type":"IA_NA","prefix_len":128,"expire":%d,"state":0,"duid":"private-identifier"},
				{"address":"2001:db8:300::","type":"IA_PD","prefix_len":56,"expire":%d,"state":0}]}`, expires.Unix(), expires.Unix())
		case "/api/dnsmasq/leases/search":
			dnsmasqReads.Add(1)
			if dnsmasqStage.Load() == 1 {
				io.WriteString(w, `{"current":1,"rowCount":0,"total":0,"rows":[]}`)
				return
			}
			fmt.Fprintf(w, `{"current":1,"rowCount":3,"total":3,"rows":[
				{"address":"192.0.2.45","expire":%d,"hostname":"dnsmasq-private-host","hwaddr":"02:51:6e:11:50:01","client_id":"dnsmasq-private-id"},
				{"address":"2001:db8:30::1","expire":0},
				{"address":"192.0.2.99","expire":%d}]}`, expires.Unix(), expires.Add(-2*time.Hour).Unix())
		default:
			t.Error("unexpected OPNsense route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tlsServer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	profile := opnsenseProfile{ID: "router-fixture", ServerID: "dev", Address: "192.0.2.100", Port: 443,
		TLSName: "example.com", CAPEM: string(ca), UnboundDNS: true}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "192.0.2.100:443" {
			t.Errorf("unexpected dial destination %q", address)
			return nil, fmt.Errorf("bad test destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, tlsServer.Listener.Addr().String())
	}
	credential := []byte(apiKey + ":" + secret)
	defer clear(credential)
	s := fixture(t)
	if err := s.DB.Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	s.Adapter = adapterFunc(func(ctx context.Context, _ string) (Observation, error) {
		obs := observation()
		obs.OPNsense = collectOPNsense(ctx, profile, credential, dial)
		return obs, nil
	})
	root := resourceID("dev", "opnsense_appliance", profile.applianceKey()+":")
	collect := func(status string) {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != status {
			t.Fatal(run, err)
		}
	}
	collect("succeeded")
	result, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true})
	if err != nil || !strings.Contains(result.Markdown, "media.example.test") || !strings.Contains(result.Markdown, "192.0.2.0/24") ||
		strings.Contains(result.Markdown, "PRIVATE-TEXT") || strings.Contains(result.Markdown, "disabled.example.test") ||
		!slices.ContainsFunc(result.Links, func(link MapLink) bool { return link.Kind == "opnsense_route_interface" && link.State == "fresh" }) {
		t.Fatal("missing scoped appliance facts", result, err)
	}
	report, err := s.AssetDocument(ctx, actor, "dev", root)
	if err != nil || report.Context == nil || !strings.Contains(report.Markdown, "media.example.test") {
		t.Fatal("appliance report is missing configured DNS data", report, err)
	}
	search, err := s.Search(ctx, actor, SearchOptions{Query: "media.example.test", ServerID: "dev", Limit: 20})
	if err != nil || len(search.Items) != 1 || search.Items[0].Kind != "opnsense_dns_record" {
		t.Fatal("configured DNS override missing from search", search, err)
	}
	routesDenied.Store(true)
	echoCredential.Store(true)
	collect("partial")
	result, err = s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true})
	if err != nil || strings.Contains(result.Markdown, secret) ||
		!slices.ContainsFunc(result.Resources, func(resource MapResource) bool {
			return resource.Kind == "opnsense_route" && resource.DataState == "stale"
		}) || !slices.ContainsFunc(result.Resources, func(resource MapResource) bool {
		return resource.Kind == "opnsense_interface" && resource.DataState == "fresh"
	}) {
		t.Fatal("partial results lost freshness or leaked credentials", result, err)
	}
	if got := requests.Load(); got != 6 {
		t.Fatalf("expected only the three configured reads per refresh, got %d", got)
	}
	profile.UnboundDNS = false
	_ = collectOPNsense(ctx, profile, credential, dial)
	if dnsReads.Load() != 2 {
		t.Fatal("read disabled DNS source")
	}
	profile.TLSName = "wrong.example.test"
	if rejected := collectOPNsense(ctx, profile, credential, dial); len(rejected.Facts) != 0 || requests.Load() != 8 {
		t.Fatal("credential reached an unverified endpoint")
	}
	profile.TLSName = "example.com"
	if keaReads.Load() != 0 {
		t.Fatal("collector queried Kea before opt-in")
	}
	routesDenied.Store(false)
	profile.KeaIPv4 = true
	collect("succeeded")
	if keaReads.Load() != 1 {
		t.Fatal("IPv4 opt-in also queried IPv6")
	}
	profile.KeaIPv6 = true
	if dnsmasqReads.Load() != 0 {
		t.Fatal("collector queried Dnsmasq before opt-in")
	}
	profile.DnsmasqDHCP = true
	collect("succeeded")
	result, err = s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true, FollowIPs: true})
	if err != nil {
		t.Fatal(err)
	}
	exported, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"192.0.2.45", "2001:db8:20::123", "2001:db8:300::/56", "2001:db8:30::1", expires.Format(time.RFC3339)} {
		if !strings.Contains(result.Markdown, value) {
			t.Fatalf("expected %q in Kea report", value)
		}
	}
	for _, value := range []string{"private-client", "private-identifier", "dnsmasq-private", "02:51:6e:11:50:01", "192.0.2.46", "192.0.2.47", "192.0.2.99"} {
		if strings.Contains(string(exported), value) {
			t.Fatalf("unexpected %q in Kea export", value)
		}
	}
	search, err = s.Search(ctx, actor, SearchOptions{Query: "2001:db8:300::/56", ServerID: "dev", Limit: 20})
	if err != nil || !slices.ContainsFunc(search.Items, func(item SearchItem) bool {
		return item.Kind == "opnsense_dhcp_lease" && item.DisplayName == "2001:db8:300::/56"
	}) {
		t.Fatal("delegated prefix missing from search", search, err)
	}
	keaStage.Store(1)
	dnsmasqStage.Store(1)
	collect("partial")
	lease := func(address, state string) bool {
		t.Helper()
		var count int64
		if err := s.DB.Model(&Resource{}).Where("server_id='dev' AND kind='opnsense_dhcp_lease' AND source<>? AND display_name=? AND data_state=?", opnsenseDnsmasqSource, address, state).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		return count == 1
	}
	if !lease("192.0.2.45", "stale") || !lease("2001:db8:20::123", "fresh") {
		t.Fatal("empty IPv4 grid retired previous leases or affected good IPv6 evidence")
	}
	var dnsmasqStale int64
	if err := s.DB.Model(&Resource{}).Where("source=? AND data_state='stale'", opnsenseDnsmasqSource).Count(&dnsmasqStale).Error; err != nil || dnsmasqStale != 2 {
		t.Fatal("ambiguous Dnsmasq response retired its prior snapshot", dnsmasqStale, err)
	}
	keaStage.Store(2)
	collect("partial")
	if !lease("192.0.2.45", "retired") || !lease("2001:db8:20::123", "stale") || lease("2001:db8:20::125", "fresh") {
		t.Fatal("complete and truncated snapshots were treated the same")
	}
	profile.ID = "superseded-profile"
	collect("partial")
	var count int64
	if err := s.DB.Model(&Resource{}).Where("kind LIKE 'opnsense_%' AND data_state='fresh'").Count(&count).Error; err != nil || count != 0 {
		t.Fatal("a superseded profile refreshed appliance facts", count, err)
	}
}
