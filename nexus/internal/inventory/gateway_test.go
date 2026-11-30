package inventory

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestGatewayConfigurationIdentityLifecycleAndContext(t *testing.T) {
	s := fixture(t)
	obs := observation()
	obs.Interfaces = []NetworkInterface{{Name: "eth0", MTU: 1500, State: "UP"}, {Name: "eth1", MTU: 1500, State: "UP"}}
	v4, err := parseRoutes(`[
 {"dst":"default","dev":"eth0","gateway":"192.0.2.1"},
 {"dst":"198.51.100.0/24","dev":"eth0","gateway":"192.0.2.1"},
 {"dst":"203.0.113.0/24","dev":"eth1","gateway":"192.0.2.1"},
 {"dst":"192.0.2.0/24","dev":"eth0"},
 {"dst":"203.0.114.0/24","dev":"eth0","via":{"host":"fe80::1"}}
]`, 4)
	if err != nil {
		t.Fatal(err)
	}
	v6, err := parseRoutes(`[{"dst":"default","dev":"eth0","gateway":"fe80::1"}]`, 6)
	if err != nil {
		t.Fatal(err)
	}
	obs.Routes = append(append([]NetworkRoute{}, v4...), v6...)
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return obs, nil })
	actor := authorization.LegacyPrincipal
	scan := func() {
		t.Helper()
		if _, err := s.Discover(context.Background(), actor, "dev"); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	gateways := func() map[string]Item {
		t.Helper()
		page, err := s.Read(actor, "dev")
		if err != nil {
			t.Fatal(err)
		}
		result := map[string]Item{}
		for _, item := range page.Items {
			if item.Kind == "gateway_address" {
				result[item.ID] = item
			}
		}
		return result
	}
	items := gateways()
	if len(items) != 4 {
		t.Fatalf("duplicate or conflated next hops: %+v", items)
	}
	primary, _ := configuredGateway(v4[0])
	id := resourceID("dev", "gateway_address", primary.key())
	firstSeen := items[id].FirstSeenAt
	if err := s.DB.Create(&ResourceLabel{ResourceID: id, Label: "Primary next hop", Revision: 1, UpdatedBy: actor, UpdatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&ExplorerPin{ActorID: actor, ResourceID: id, CreatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	scan()
	if got := gateways()[id]; !got.FirstSeenAt.Equal(firstSeen) || got.Details.(GatewayAddress) != primary {
		t.Fatal("rediscovery changed stable identity", got)
	}
	links, err := s.Relationships(actor, "dev", "", 200)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, link := range links.Items {
		if link.Kind == "uses_gateway" {
			count++
			if _, ok := items[link.TargetID]; !ok {
				t.Fatal("gateway reference points outside observed set", link)
			}
		}
	}
	if count != 5 {
		t.Fatal("expected one reference for each configured route next hop", count)
	}
	impact, err := s.Impact(context.Background(), actor, "dev", id, "", 100)
	if err != nil || !impact.Supported || len(impact.Items) != 2 {
		t.Fatal("gateway impact lost direct route references", impact, err)
	}
	for _, item := range impact.Items {
		if item.Relationship.Kind != "uses_gateway" || item.Basis != "reference" || item.Relationship.Evidence.Confidence != "observed" {
			t.Fatal(item)
		}
	}
	search, err := s.Search(context.Background(), actor, SearchOptions{Query: "192.0.2.1", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range search.Items {
		if item.ID == id {
			found = slices.Contains(item.MatchedFields, "gateway")
		}
	}
	if !found {
		t.Fatal("configured gateway not searchable by IP")
	}
	report, err := s.AssetDocument(context.Background(), actor, "dev", id)
	if err != nil || !strings.Contains(report.Markdown, "reachability unverified") {
		t.Fatal("report overstates configuration evidence", report, err)
	}
	// Collector failure leaves IPv4 configuration stale without disturbing IPv6.
	obs.Routes = v6
	obs.Routes4OK = false
	scan()
	for _, item := range gateways() {
		gateway := item.Details.(GatewayAddress)
		want := "fresh"
		if gateway.RouteFamily == 4 {
			want = "stale"
		}
		if item.DataState != want {
			t.Fatal("route-family collectors conflated", item)
		}
	}
	obs.Routes4OK = true
	scan()
	scan()
	if gateways()[id].DataState != "retired" {
		t.Fatal("confirmed absence did not retire gateway")
	}
	history, err := s.History(actor, "dev", id, "", 20)
	if err != nil || len(history.Items) != 2 || history.Items[0].Kind != "retired" {
		t.Fatal("repeated absence changed history", history, err)
	}
	page, err := s.Explorer(context.Background(), actor, ExplorerOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if item.ID == id && item.Annotations != nil {
			t.Fatal("retired gateway exposed manual overlay")
		}
	}
	obs.Routes = append(append([]NetworkRoute{}, v4...), v6...)
	scan()
	page, err = s.Explorer(context.Background(), actor, ExplorerOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if item.ID == id {
			if item.Annotations == nil || item.Annotations.Label != "Primary next hop" || !item.Annotations.Pinned || !item.FirstSeenAt.Equal(firstSeen) {
				t.Fatal("reappearance lost gateway history or overlay", item)
			}
			return
		}
	}
	t.Fatal("gateway did not reappear")
}

func TestConfiguredGatewayDoesNotGuessMissingOrInvalidNextHops(t *testing.T) {
	for _, route := range []NetworkRoute{
		{Family: 4},
		{Family: 4, Gateway: "not-an-address"},
		{Family: 4, Gateway: "0.0.0.0"},
		{Family: 6, Gateway: "::"},
		{Family: 4, Gateway: "224.0.0.1"},
		{Family: 6, Gateway: "fe80::1%eth0"},
		{Family: 1, Gateway: "192.0.2.1"},
		{Family: 4, Gateway: "192.0.2.1", InterfaceName: "invalid interface"},
	} {
		if _, ok := configuredGateway(route); ok {
			t.Fatal("invented configured next hop", route)
		}
	}
	route := NetworkRoute{Family: 4, Gateway: "192.0.2.1"}
	gateway, ok := configuredGateway(route)
	if !ok || gateway.InterfaceName != "" || !strings.Contains(gateway.name(), "unknown interface") {
		t.Fatal("inferred an interface", gateway)
	}
}
