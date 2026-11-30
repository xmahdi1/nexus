package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
)

func TestConfiguredUpstreamProjectionsKeepBothEndpointsScoped(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	visible, hidden, route := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	hiddenRoute := strings.Repeat("1", 64)
	for _, fixture := range []struct{ id, server, address string }{
		{visible, "dev", "http://backend.example.test:8080"},
		{hidden, "prod", "http://hidden-upstream.example.test:9000"},
	} {
		resource := inventory.Resource{ID: fixture.id, ServerID: fixture.server, Kind: "proxy_upstream", NaturalKey: "nginx " + fixture.address, DisplayName: "nginx upstream " + fixture.address, Source: "nginx-config", DataState: "fresh", LastVerifiedAt: time.Now()}
		if err := database.Create(&resource).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.Exec("INSERT INTO inventory_proxy_upstreams(resource_id,engine,address)VALUES(?,'nginx',?)", fixture.id, fixture.address).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Create(&inventory.Resource{ID: route, ServerID: "dev", Kind: "proxy_route", NaturalKey: "fixture-route", DisplayName: "app.example.test:443/", Source: "nginx-config", DataState: "fresh", LastVerifiedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("INSERT INTO inventory_proxy_routes(resource_id,engine,host,path,match_kind,port,tls,upstreams)VALUES(?,'nginx','app.example.test','/','prefix',443,1,?)", route, `["http://backend.example.test:8080"]`).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&inventory.Resource{ID: hiddenRoute, ServerID: "prod", Kind: "proxy_route", NaturalKey: "foreign-route", DisplayName: "hidden-upstream route", Source: "nginx-config", DataState: "fresh", LastVerifiedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	for i, endpoints := range [][2]string{{route, visible}, {route, hidden}, {hiddenRoute, visible}} {
		if err := database.Create(&inventory.Relationship{ID: strings.Repeat(string(rune('d'+i)), 64), ServerID: "dev", SourceID: endpoints[0], TargetID: endpoints[1], Kind: "uses_configured_upstream", Source: "nginx-config", DataState: "fresh", LastVerifiedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{
		"/api/inventory/explorer",
		"/api/inventory/search?q=upstream",
		"/api/servers/dev/inventory/resources/" + visible + "/documentation",
		"/api/servers/dev/inventory/resources/" + visible + "/impact",
	} {
		r := policyRequest(router, cookie, "GET", path, "")
		if r.Code != 200 || strings.Contains(r.Body.String(), "hidden-upstream") || strings.Contains(r.Body.String(), hidden) {
			t.Fatal("foreign endpoint exposed", path, r.Code, r.Body)
		}
	}
	r := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory/resources/"+visible+"/impact", "")
	var impact inventory.ImpactPage
	if json.Unmarshal(r.Body.Bytes(), &impact) != nil || !impact.Supported || len(impact.Items) != 1 || impact.Items[0].Dependent.ID != route || impact.Next != "" {
		t.Fatal("foreign edge affected impact results or count", r.Body)
	}
	for _, path := range []string{
		"/api/servers/dev/inventory/resources/" + hidden + "/documentation",
		"/api/servers/prod/inventory/resources/" + hidden + "/documentation",
		"/api/servers/prod/inventory/resources/" + hidden + "/impact",
	} {
		if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 404 {
			t.Fatal("foreign upstream oracle", path, r.Code)
		}
	}
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory/resources/"+visible+"/documentation", ""); r.Code != 403 {
		t.Fatal("report bypassed export authority", r.Code)
	}
	if err := database.Exec("DELETE FROM role_grants WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", "/api/inventory/explorer", ""); r.Code != 403 {
		t.Fatal("revoked scope remained readable", r.Code)
	}
}
