package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
)

func TestConfiguredGatewayProjectionsKeepHostAndExportScope(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	visible, hidden := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, fixture := range []struct{ id, server, address, name string }{{visible, "dev", "192.0.2.1", "192.0.2.1 via eth0 (IPv4 route)"}, {hidden, "prod", "203.0.113.1", "HIDDEN-GATEWAY"}} {
		resource := inventory.Resource{ID: fixture.id, ServerID: fixture.server, Kind: "gateway_address", NaturalKey: "4 eth0 " + fixture.address, DisplayName: fixture.name, Source: "ip-route-v4", DataState: "fresh", LastVerifiedAt: time.Now()}
		if err := database.Create(&resource).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.Exec("INSERT INTO inventory_gateway_addresses(resource_id,interface_name,address,route_family)VALUES(?,'eth0',?,4)", fixture.id, fixture.address).Error; err != nil {
			t.Fatal(err)
		}
	}
	r := policyRequest(router, cookie, "GET", "/api/inventory/explorer", "")
	var page inventory.ExplorerPage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != visible || strings.Contains(r.Body.String(), "HIDDEN-") {
		t.Fatal(r.Code, r.Body)
	}
	for _, path := range []string{
		"/api/inventory/search?q=gateway",
		"/api/servers/dev/inventory/resources/" + visible + "/documentation",
		"/api/servers/dev/inventory/resources/" + visible + "/impact",
	} {
		r := policyRequest(router, cookie, "GET", path, "")
		if r.Code != 200 || strings.Contains(r.Body.String(), "HIDDEN-") || strings.Contains(r.Body.String(), "203.0.113.1") {
			t.Fatal("gateway projection scope", path, r.Code, r.Body)
		}
	}
	for _, path := range []string{
		"/api/servers/dev/inventory/resources/" + hidden + "/documentation",
		"/api/servers/prod/inventory/resources/" + hidden + "/documentation",
		"/api/servers/prod/inventory/resources/" + hidden + "/impact",
	} {
		if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 404 {
			t.Fatal("foreign gateway oracle", path, r.Code)
		}
	}
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory/resources/"+visible+"/documentation", ""); r.Code != 403 {
		t.Fatal("gateway report bypassed export authority", r.Code)
	}
	if err := database.Exec("DELETE FROM role_grants WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", "/api/inventory/explorer", ""); r.Code != 403 {
		t.Fatal("revoked gateway scope remained readable", r.Code)
	}
}
