package inventory

import (
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestAdGuardDiscoveryTracksRewriteStateAndMapEvidence(t *testing.T) {
	ctx := context.Background()
	const actor = authorization.LegacyPrincipal
	const username = "fixture-owner"
	const password = "DisposableAdGuardCredential"
	var state atomic.Int32
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, secret, ok := r.BasicAuth()
		if !ok || name != username || secret != password || r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Error("collector sent an unexpected request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/control/rewrite/settings":
			switch state.Load() {
			case 1:
				fmt.Fprint(w, `{"enabled":false}`)
			case 2:
				http.Redirect(w, r, "/unexpected", http.StatusFound)
			default:
				fmt.Fprint(w, `{"enabled":true}`)
			}
		case "/control/rewrite/list":
			if state.Load() == 3 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if state.Load() == 4 {
				fmt.Fprintf(w, `[{"domain":"\u0044%s.example.test","answer":"192.0.2.53","enabled":true}]`, password[1:])
				return
			}
			fmt.Fprint(w, `[
				{"domain":"media.example.test","answer":"192.0.2.53","enabled":true},
				{"domain":"disabled.example.test","answer":"192.0.2.53","enabled":false},
				{"domain":"*.example.test","answer":"AAAA","enabled":true},
				{"domain":"alias.example.test","answer":"media.example.test","enabled":true},
				{"domain":"exception.example.test","answer":"exception.example.test","enabled":true},
				{"domain":"ipv6.example.test","answer":"2001:db8::33","enabled":true},
				{"domain":"legacy.example.test","answer":"192.0.2.53"}
			]`)
		default:
			t.Error("unexpected AdGuard Home endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tlsServer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	profile := dnsApplianceProfile{ID: "adguard-fixture", ServerID: "dev", Address: "192.0.2.160", Port: 443,
		TLSName: "example.com", CAPEM: string(ca)}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "192.0.2.160:443" {
			return nil, fmt.Errorf("unexpected dial destination %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, tlsServer.Listener.Addr().String())
	}
	s := fixture(t)
	if err := s.DB.Table(adguardProfileTable).Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	peer := models.Server{ID: "peer", Name: "Peer", Host: "127.0.0.1", Port: 1, Username: "fixture"}
	if err := s.DB.Create(&peer).Error; err != nil {
		t.Fatal(err)
	}
	s.Adapter = adapterFunc(func(ctx context.Context, server string) (Observation, error) {
		obs := observation()
		if server == "dev" {
			obs.AdGuard = collectAdGuard(ctx, profile, []byte(username+":"+password), dial)
		} else {
			obs.Interfaces = []NetworkInterface{{Name: "eth0", State: "UP"}}
			obs.Addresses = []NetworkAddress{{InterfaceName: "eth0", Address: "192.0.2.53", PrefixLength: 24, Scope: "global"}}
		}
		return obs, nil
	})
	if _, err := s.Discover(ctx, actor, "peer"); err != nil {
		t.Fatal(err)
	}
	root := resourceID("dev", "adguard_appliance", profile.applianceKey())
	refresh := func(status string) InfrastructureMap {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != status {
			t.Fatal(run, err)
		}
		result, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, FollowIPs: true, Report: true})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := refresh("succeeded")
	for _, want := range []string{"AAAA passthrough", "CNAME passthrough", "effective state enabled", "effective state unknown", "effective state disabled", "2001:db8::33"} {
		if !strings.Contains(result.Markdown, want) {
			t.Fatalf("missing %q from %s", want, result.Markdown)
		}
	}
	var addressMatches int
	for _, link := range result.Links {
		if link.Kind == "address_match" {
			addressMatches++
		}
	}
	if addressMatches != 1 {
		t.Fatalf("wanted one match for an enabled address rewrite, got %d", addressMatches)
	}
	search, err := s.Search(ctx, actor, SearchOptions{Query: "alias.example.test", ServerID: "dev", Limit: 20})
	if err != nil || len(search.Items) != 1 || search.Items[0].Kind != "adguard_dns_rewrite" {
		t.Fatal("rewrite is missing from authorized search", search, err)
	}
	state.Store(1)
	result = refresh("succeeded")
	if !strings.Contains(result.Markdown, "rewrites disabled") || slices.ContainsFunc(result.Links, func(link MapLink) bool { return link.Kind == "address_match" }) {
		t.Fatal("globally disabled rewrites were treated as active")
	}
	state.Store(2)
	result = refresh("partial")
	if !strings.Contains(result.Markdown, "rewrites unknown") || slices.ContainsFunc(result.Links, func(link MapLink) bool { return link.Kind == "address_match" }) {
		t.Fatal("missing settings were treated as enabled")
	}
	state.Store(3)
	result = refresh("partial")
	if !slices.ContainsFunc(result.Resources, func(resource MapResource) bool {
		return resource.Kind == "adguard_dns_rewrite" && resource.DataState == "stale"
	}) {
		t.Fatal("denied list did not retain stale rewrites")
	}
	state.Store(4)
	result = refresh("partial")
	if strings.Contains(strings.ToLower(result.Markdown), strings.ToLower(password)) {
		t.Fatal("the appliance's credential appeared in a generated report")
	}
}
