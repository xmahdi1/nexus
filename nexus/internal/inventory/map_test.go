package inventory

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestInfrastructureMapTraversesObservedLinksAndSeparatesAddressMatches(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	actor := authorization.LegacyPrincipal
	for _, server := range []string{"backend", "duplicate"} {
		if err := s.DB.Create(&models.Server{ID: server, Name: server, Host: "127.0.0.1", Port: 1, Username: "fixture"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	upstream, _ := configuredUpstream("nginx", "http://192.0.2.42:8080")
	route := ProxyRoute{Engine: "nginx", Host: "portal.example.test", Path: "/", Port: 80, MatchKind: "prefix",
		Upstreams: []string{upstream.Address}}
	s.Adapter = adapterFunc(func(_ context.Context, server string) (Observation, error) {
		obs := observation()
		if server == "dev" {
			obs.ProxyRoutes = []ProxyRoute{route}
		} else {
			obs.Interfaces = []NetworkInterface{{Name: "eth0", State: "UP"}}
			obs.Addresses = []NetworkAddress{{InterfaceName: "eth0", Address: "192.0.2.42", PrefixLength: 24, Scope: "global"}}
		}
		return obs, nil
	})
	collect := func(server string) {
		t.Helper()
		if _, err := s.Discover(ctx, actor, server); err != nil {
			t.Fatal(err)
		}
	}
	collect("dev")
	collect("backend")
	root := resourceID("dev", "proxy_route", route.key())
	build := func(options MapOptions) InfrastructureMap {
		t.Helper()
		page, err := s.InfrastructureMap(ctx, actor, "dev", root, options)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	local := build(MapOptions{Depth: 5})
	if len(local.Resources) < 2 || slices.ContainsFunc(local.Resources, func(node MapResource) bool { return node.ServerID != "dev" }) {
		t.Fatal("address matches were enabled without a request", local)
	}
	shallow := build(MapOptions{Depth: 1, FollowIPs: true})
	if slices.ContainsFunc(shallow.Resources, func(node MapResource) bool { return node.ServerID == "backend" }) {
		t.Fatal("map exceeded its depth", shallow)
	}
	page := build(MapOptions{Depth: 5, FollowIPs: true, Report: true})
	if !slices.ContainsFunc(page.Links, func(link MapLink) bool { return link.Kind == "address_match" && link.AddressOnly }) ||
		!slices.ContainsFunc(page.Resources, func(node MapResource) bool { return node.ServerID == "backend" && node.Kind == "host" }) ||
		!strings.Contains(page.Markdown, "Address matches are candidates") {
		t.Fatal("missing recursive address match", page)
	}
	for i, node := range page.Resources {
		if slices.ContainsFunc(page.Resources[:i], func(previous MapResource) bool { return node.ID == previous.ID }) {
			t.Fatal("cyclic traversal duplicated a resource", node.ID)
		}
	}
	if err := s.DB.Model(&Resource{}).Where("server_id='backend' AND kind='address'").
		Update("data_state", "stale").Error; err != nil {
		t.Fatal(err)
	}
	if stale := build(MapOptions{Depth: 5, FollowIPs: true}); slices.ContainsFunc(stale.Links, func(link MapLink) bool { return link.AddressOnly }) {
		t.Fatal("address matches used a stale address", stale)
	}
	collect("backend")
	collect("duplicate")
	ambiguous := build(MapOptions{Depth: 5, FollowIPs: true})
	if slices.ContainsFunc(ambiguous.Links, func(link MapLink) bool { return link.AddressOnly }) {
		t.Fatal("ambiguous address joined unrelated hosts", ambiguous)
	}
}

func TestPassiveNeighborsNormalizeCacheEntries(t *testing.T) {
	rows, complete := parseNeighbors(`[
		{"dst":"192.0.2.42","dev":"eth0","lladdr":"00:00:5e:00:53:01","state":["STALE"]},
		{"dst":"192.0.2.42","dev":"eth0","state":["STALE"]},
		{"dst":"fe80::42","dev":"eth0","state":["REACHABLE"]},
		{"dst":"192.0.2.99","dev":"eth0","state":["FAILED"]},
		{"dst":"0.0.0.0","dev":"eth0","state":["PERMANENT"]},
		{"dst":"192.0.2.100","dev":"bad interface","state":["REACHABLE"]}
	]`)
	if !complete || len(rows) != 2 || rows[0] != (NetworkNeighbor{"192.0.2.42", "eth0", "STALE"}) ||
		rows[1].Address != "fe80::42" {
		t.Fatal(rows, complete)
	}
	if _, complete := parseNeighbors(`{"dst":"192.0.2.42"}`); complete {
		t.Fatal("accepted invalid collection result")
	}
}
