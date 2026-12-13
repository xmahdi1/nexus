package inventory

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestInfrastructureMapMatchesFreshProxmoxRegistrations(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	const actor = authorization.LegacyPrincipal
	const registration = 1760000000123
	for _, server := range []string{"dev", "peer", "restored"} {
		if server != "dev" {
			if err := s.DB.Create(&models.Server{ID: server, Name: server, Host: "127.0.0.1", Port: 1, Username: "fixture"}).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := s.DB.Create(&proxmoxProfile{ID: "profile-" + server, ServerID: server}).Error; err != nil {
			t.Fatal(err)
		}
	}
	guests := map[string]ProxmoxResource{
		"dev":      {ObjectType: "qemu", Node: "pve-one", Name: "web", GuestID: 200, State: "running", GuestUID: "abcdefghijklmnopqrst", GuestRegistrationMS: registration},
		"peer":     {ObjectType: "qemu", Node: "pve-two", Name: "web-renamed", GuestID: 301, State: "running", GuestUID: "abcdefghijklmnopqrst", GuestRegistrationMS: registration},
		"restored": {ObjectType: "qemu", Node: "pve-three", Name: "web", GuestID: 200, State: "running", GuestUID: "abcdefghijklmnopqrst", GuestRegistrationMS: registration + 1},
	}
	s.Adapter = adapterFunc(func(_ context.Context, server string) (Observation, error) {
		obs := observation()
		obs.Proxmox = proxmoxObservation{Profile: "profile-" + server, Resources: []ProxmoxResource{guests[server]},
			Complete: map[string]bool{"proxmox-node": true, "proxmox-qemu": true, "proxmox-lxc": true, "proxmox-storage": true}}
		return obs, nil
	})
	for server := range guests {
		if _, err := s.Discover(ctx, actor, server); err != nil {
			t.Fatal(err)
		}
	}
	root := resourceID("dev", "proxmox_qemu", guests["dev"].key())
	peer := resourceID("peer", "proxmox_qemu", guests["peer"].key())
	build := func(options MapOptions) InfrastructureMap {
		t.Helper()
		page, err := s.InfrastructureMap(ctx, actor, "dev", root, options)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	isMatch := func(link MapLink) bool { return link.ProxmoxMatch }
	if page := build(MapOptions{Depth: 3}); slices.ContainsFunc(page.Links, isMatch) {
		t.Fatal("map matched guests by default", page)
	}
	page := build(MapOptions{Depth: 3, FollowProxmoxIDs: true, Report: true})
	var matches []MapLink
	for _, link := range page.Links {
		if link.ProxmoxMatch {
			matches = append(matches, link)
		}
	}
	if len(matches) != 1 || matches[0].State != "fresh" ||
		!((matches[0].From == root && matches[0].To == peer) || (matches[0].From == peer && matches[0].To == root)) ||
		!strings.Contains(page.Markdown, "share a guest UID and registration time") ||
		slices.ContainsFunc(page.Resources, func(node MapResource) bool { return node.ServerID == "restored" }) {
		t.Fatal("map missed or overstated the registration match", page)
	}
	if err := s.DB.Model(&Resource{}).Where("id=?", peer).
		Update("last_verified_at", time.Now().Add(-30*24*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if page := build(MapOptions{Depth: 3, FollowProxmoxIDs: true}); slices.ContainsFunc(page.Links, isMatch) {
		t.Fatal("map matched an expired observation", page)
	}
}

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
