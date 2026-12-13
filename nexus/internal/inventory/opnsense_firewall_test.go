package inventory

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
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

const opnsenseFirewallHeader = "@uuid;sequence;enabled;quick;log;action;direction;ipprotocol;protocol;interface;interfacenot;source_net;source_not;source_port;destination_net;destination_not;destination_port;description\n"

const opnsenseFirewallRulesFixture = opnsenseFirewallHeader +
	"68dc2e41-f7d8-47e1-a338-b88b9b319ead;10;1;1;1;pass;in;inet;TCP/UDP;lan,opt1;0;192.0.2.0/24;0;;198.51.100.55;0;443;\"Private note; \"\"quoted\"\"\"\n" +
	"68dc2e41-f7d8-47e1-a338-b88b9b319eae;10;0;0;0;block;any;inet6;any;wan;1;2001:db8:20::/64;1;;any;0;;Private change metadata\n"

func TestOPNsenseFirewallRejectsAmbiguousCSV(t *testing.T) {
	unsafe := strings.Replace(opnsenseFirewallRulesFixture, `""quoted""`, `\"quoted\"`, 1)
	for _, input := range []string{unsafe, opnsenseFirewallHeader, strings.TrimSuffix(opnsenseFirewallRulesFixture, "\n")} {
		if rules, ok := parseOPNsenseFirewall([]byte(input), "example.test", func(...string) bool { return false }); ok || len(rules) != 0 {
			t.Fatal("an incomplete or ambiguous export published rules")
		}
	}
}

func TestOPNsenseFirewallThroughScopedGateway(t *testing.T) {
	const actor = authorization.LegacyPrincipal
	key, secret := strings.Repeat("J", 32), strings.Repeat("W", 32)
	var stage, firewallReads atomic.Int32
	fw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, valid := r.BasicAuth()
		if !valid || user != key || password != secret || r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Error("unexpected OPNsense request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/api/interfaces/overview/interfaces_info":
			io.WriteString(w, `{"total":0,"rows":[]}`)
		case "/api/diagnostics/interface/get_routes":
			io.WriteString(w, `[]`)
		case opnsenseFirewallPath:
			firewallReads.Add(1)
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			switch stage.Load() {
			case 1:
				io.WriteString(w, strings.TrimSuffix(opnsenseFirewallRulesFixture, "\n"))
			case 2:
				w.Header().Set("Content-Type", "text/html")
			case 3:
				// A genuine zero-rule export is empty CSV.
			default:
				io.WriteString(w, opnsenseFirewallRulesFixture)
			}
		default:
			t.Error("request outside the allowlist")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fw.Close()
	profile := opnsenseProfile{ID: "firewall-fixture", ServerID: "dev", Address: "192.0.2.160", Port: 443, TLSName: "example.com",
		CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fw.Certificate().Raw}))}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "192.0.2.160:443" {
			return nil, errors.New("unexpected fixture destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, fw.Listener.Addr().String())
	}
	s := fixture(t)
	if err := s.DB.Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	credential := []byte(key + ":" + secret)
	defer clear(credential)
	s.Adapter = adapterFunc(func(ctx context.Context, _ string) (Observation, error) {
		obs := observation()
		obs.OPNsense = collectOPNsense(ctx, profile, credential, dial)
		return obs, nil
	})
	collect := func(status string) {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != status {
			t.Fatal(run, err)
		}
	}
	collect("succeeded")
	if firewallReads.Load() != 0 {
		t.Fatal("collector queried firewall rules before opt-in")
	}
	profile.FirewallRules = true
	collect("succeeded")
	root := resourceID("dev", "opnsense_appliance", profile.applianceKey()+":")
	result, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true})
	if err != nil || !strings.Contains(result.Markdown, "enabled, in inet TCP/UDP") ||
		!strings.Contains(result.Markdown, "interfaces except wan") ||
		!strings.Contains(result.Markdown, "except 2001:db8:20::/64") {
		t.Fatal("configured rule facts missing from report", err)
	}
	if !slices.ContainsFunc(result.Links, func(link MapLink) bool {
		return link.Kind == "opnsense_has_configured_rule" && link.State == "fresh" && !link.AddressOnly
	}) {
		t.Fatal("missing appliance relationship for configured rules")
	}
	export, err := json.Marshal(result)
	if err != nil || strings.Contains(string(export), "Private") {
		t.Fatal("the report included discarded fields", err)
	}
	search, err := s.Search(ctx, actor, SearchOptions{Query: "198.51.100.55", ServerID: "dev", Limit: 20})
	if err != nil || !slices.ContainsFunc(search.Items, func(item SearchItem) bool {
		return item.Kind == "opnsense_firewall_rule" && item.DisplayName == "Rule 10 · pass"
	}) {
		t.Fatal("configured destination is missing from inventory search", err)
	}
	count := func(state string) int64 {
		t.Helper()
		var rows int64
		if err := s.DB.Model(&Resource{}).Where("server_id='dev' AND kind='opnsense_firewall_rule' AND data_state=?", state).Count(&rows).Error; err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if count("fresh") != 2 {
		t.Fatal("rule identities or disabled rules were lost")
	}
	for _, partial := range []int32{1, 2} {
		stage.Store(partial)
		collect("partial")
		if count("stale") != 2 || count("retired") != 0 {
			t.Fatal("unconfirmed export removed or refreshed rules")
		}
	}
	stage.Store(0)
	profile.ID = "superseded"
	collect("partial")
	if count("stale") != 2 || count("fresh") != 0 {
		t.Fatal("superseded connection refreshed rule data")
	}
	profile.ID = "firewall-fixture"
	stage.Store(3)
	collect("succeeded")
	if count("retired") != 2 {
		t.Fatal("complete empty export did not retire previous rules")
	}
}
