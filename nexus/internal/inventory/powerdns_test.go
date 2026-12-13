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

func TestPowerDNSDiscoveryScopesZoneReadsAndPreservesZoneIdentity(t *testing.T) {
	ctx := context.Background()
	const actor = authorization.LegacyPrincipal
	const apiKey = "DisposablePowerDNSFixtureKey"
	var state, zoneReads atomic.Int32
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("X-API-Key") != apiKey {
			t.Error("unexpected PowerDNS request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case powerDNSServerPath:
			if state.Load() == 2 {
				fmt.Fprint(w, `{"id":"localhost","daemon_type":"recursor"}`)
			} else {
				fmt.Fprint(w, `{"id":"localhost","daemon_type":"authoritative"}`)
			}
		case powerDNSZonesPath:
			zoneReads.Add(1)
			if r.URL.Query().Get("dnssec") != "false" || len(r.URL.Query()) != 2 {
				t.Error("unexpected zone query")
			}
			switch r.URL.Query().Get("zone") {
			case "example.test.":
				fmt.Fprint(w, `[{"id":"parent-42","name":"example.test.","kind":"Native","url":"https://invalid.example.test/other"}]`)
			case "child.example.test.":
				if state.Load() == 1 {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				fmt.Fprint(w, `[{"id":"child-42","name":"child.example.test.","kind":"Primary"}]`)
			default:
				t.Error("read outside the selected zones")
				w.WriteHeader(http.StatusBadRequest)
			}
		case powerDNSZonesPath + "/parent-42":
			fmt.Fprint(w, `{"id":"parent-42","name":"example.test.","rrsets":[
				{"name":"shared.child.example.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.41","disabled":false}],"comments":[{"content":"PRIVATE-COMMENT"}]},
				{"name":"ipv6.example.test.","type":"AAAA","ttl":120,"records":[{"content":"2001:db8::41","disabled":false}]},
				{"name":"inactive.example.test.","type":"A","ttl":120,"records":[{"content":"192.0.2.42","disabled":true}]},
				{"name":"legacy.example.test.","type":"A","ttl":120,"records":[{"content":"192.0.2.43"}]},
				{"name":"alias.example.test.","type":"CNAME","ttl":60,"records":[{"content":"target.example.test.","disabled":true}]},
				{"name":"secret.example.test.","type":"TXT","ttl":60,"records":[{"content":"PRIVATE-TXT","disabled":false}]}
			]}`)
		case powerDNSZonesPath + "/child-42":
			fmt.Fprint(w, `{"id":"child-42","name":"child.example.test.","rrsets":[
				{"name":"shared.child.example.test.","type":"A","ttl":600,"records":[{"content":"192.0.2.41","disabled":false}]}
			]}`)
		default:
			t.Error("unexpected PowerDNS endpoint")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer tlsServer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	profile := dnsApplianceProfile{ID: "pdns-fixture", ServerID: "dev", Address: "192.0.2.170", Port: 443,
		TLSName: "example.com", CAPEM: string(ca), ZonesJSON: `["example.test","child.example.test"]`}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "192.0.2.170:443" {
			return nil, fmt.Errorf("unexpected dial destination %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, tlsServer.Listener.Addr().String())
	}
	s := fixture(t)
	if err := s.DB.Table(powerDNSProfileTable).Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&models.Server{ID: "peer", Name: "Peer", Host: "127.0.0.1", Port: 1, Username: "fixture"}).Error; err != nil {
		t.Fatal(err)
	}
	s.Adapter = adapterFunc(func(ctx context.Context, server string) (Observation, error) {
		obs := observation()
		if server == "dev" {
			obs.PowerDNS = collectPowerDNS(ctx, profile, []byte(apiKey), dial)
		} else {
			obs.Interfaces = []NetworkInterface{{Name: "eth0", State: "UP"}}
			obs.Addresses = []NetworkAddress{
				{InterfaceName: "eth0", Address: "192.0.2.41", PrefixLength: 24, Scope: "global"},
				{InterfaceName: "eth0", Address: "192.0.2.42", PrefixLength: 24, Scope: "global"},
				{InterfaceName: "eth0", Address: "192.0.2.43", PrefixLength: 24, Scope: "global"},
			}
		}
		return obs, nil
	})
	if _, err := s.Discover(ctx, actor, "peer"); err != nil {
		t.Fatal(err)
	}
	root := resourceID("dev", "powerdns_appliance", profile.applianceKey())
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
	for _, want := range []string{"zone example.test", "zone child.example.test", "configured TTL 300 seconds", "configured TTL 600 seconds", "2001:db8::41", "disabled"} {
		if !strings.Contains(result.Markdown, want) {
			t.Fatalf("missing %q from %s", want, result.Markdown)
		}
	}
	if strings.Contains(result.Markdown, "PRIVATE-") || strings.Contains(result.Markdown, apiKey) {
		t.Fatal("PowerDNS export included unrelated fields")
	}
	var matches int
	for _, link := range result.Links {
		if link.AddressOnly {
			matches++
		}
	}
	if matches != 2 {
		t.Fatalf("expected matches for only the two enabled records with a peer address, got %d", matches)
	}
	search, err := s.Search(ctx, actor, SearchOptions{Query: "shared.child.example.test", ServerID: "dev", Limit: 20})
	if err != nil || len(search.Items) != 2 || search.Items[0].ID == search.Items[1].ID {
		t.Fatal("records with the same name were merged across zones", search, err)
	}
	state.Store(1)
	result = refresh("partial")
	if !slices.ContainsFunc(result.Resources, func(resource MapResource) bool {
		return resource.Kind == "powerdns_zone" && resource.DisplayName == "child.example.test" && resource.DataState == "stale"
	}) || !slices.ContainsFunc(result.Resources, func(resource MapResource) bool {
		return resource.Kind == "powerdns_zone" && resource.DisplayName == "example.test" && resource.DataState == "fresh"
	}) {
		t.Fatal("a denied zone did not preserve the other zone's fresh state")
	}
	state.Store(2)
	prior := zoneReads.Load()
	if response := collectPowerDNS(ctx, profile, []byte(apiKey), dial); response.Root != nil || prior != zoneReads.Load() {
		t.Fatal("collector accepted a PowerDNS Recursor")
	}
}
