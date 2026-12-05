package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestExplorerScopesBothEndpointsBeforeLabelsAndPagination(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	path := "/api/inventory/explorer"
	if r := policyRequest(disabled, cookie, "GET", path, ""); r.Code != 404 {
		t.Fatal("feature enabled implicitly", r.Code)
	}
	visible := []string{strings.Repeat("f", 63) + "1", strings.Repeat("f", 63) + "2"}
	hidden := strings.Repeat("0", 64)
	for _, row := range []inventory.Resource{
		{ID: hidden, ServerID: "prod", Kind: "unknown", NaturalKey: "hidden", DisplayName: "HIDDEN-RESOURCE", Source: "fixture", DataState: "fresh"},
		{ID: visible[0], ServerID: "dev", Kind: "service", NaturalKey: "one", DisplayName: "visible-one", Source: "fixture", DataState: "fresh", LastVerifiedAt: time.Now().Add(-time.Hour)},
		{ID: visible[1], ServerID: "dev", Kind: "service", NaturalKey: "two", DisplayName: "visible-two", Source: "fixture", DataState: "fresh", LastVerifiedAt: time.Now()},
	} {
		if err := database.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range visible {
		if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub)VALUES(?,?,'loaded','active','running')", id, []string{"one.service", "two.service"}[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []inventory.Relationship{
		{ID: strings.Repeat("1", 64), ServerID: "dev", SourceID: visible[0], TargetID: visible[1], Source: "fixture", Kind: "observed", DataState: "fresh", LastVerifiedAt: time.Now().Add(-time.Hour)},
		{ID: strings.Repeat("2", 64), ServerID: "dev", SourceID: visible[0], TargetID: hidden, Source: "fixture", Kind: "forged-cross-host", DataState: "fresh"},
	} {
		if err := database.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(query string) inventory.ExplorerPage {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path+query, "")
		if r.Code != 200 || strings.Contains(r.Body.String(), "HIDDEN") || strings.Contains(r.Body.String(), "prod") {
			t.Fatalf("Explorer scope failed: %d %s", r.Code, r.Body.String())
		}
		var page inventory.ExplorerPage
		if err := json.Unmarshal(r.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	page := read("?limit=1")
	if len(page.Items) != 1 || page.Items[0].ID != visible[0] || page.Next != visible[0] || len(page.Relationships) != 1 {
		t.Fatal("page window leaked or filtered after limiting", page)
	}
	if page.Items[0].DataState != "stale" {
		t.Fatal("freshness policy omitted")
	}
	page = read("?after=" + page.Next + "&limit=1")
	if len(page.Items) != 1 || page.Items[0].ID != visible[1] || page.Next != "" {
		t.Fatal("unstable cursor", page)
	}
	page = read("")
	if len(page.Hosts) != 1 || page.Hosts[0].ID != "dev" || page.Hosts[0].CollectionStatus != "never_collected" || len(page.Relationships) != 1 || page.Relationships[0].DataState != "stale" {
		t.Fatal("scope or provenance", page)
	}
	for _, query := range []string{"?serverId=prod", "?serverId=missing"} {
		if r := policyRequest(router, cookie, "GET", path+query, ""); r.Code != 404 {
			t.Fatal("explicit hidden host was distinguishable", r.Code)
		}
	}
	for _, query := range []string{"?limit=0", "?limit=201", "?limit=no", "?after=invalid", "?hostsAfter=" + strings.Repeat("x", 129)} {
		if r := policyRequest(router, cookie, "GET", path+query, ""); r.Code != 400 {
			t.Fatal("invalid page accepted", query, r.Code)
		}
	}
	links := make([]inventory.Relationship, 1000)
	for i := range links {
		links[i] = inventory.Relationship{ID: fmt.Sprintf("%064x", i+3), ServerID: "dev", SourceID: visible[0], TargetID: visible[1], Source: "fixture", Kind: "observed", DataState: "fresh", LastVerifiedAt: time.Now()}
	}
	if err := database.CreateInBatches(links, 100).Error; err != nil {
		t.Fatal(err)
	}
	page = read("")
	if !page.LinksLimited || len(page.Relationships) != 1000 {
		t.Fatal("relationship limit was silent or unbounded")
	}
	if err := database.Exec("DELETE FROM role_grants WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 403 {
		t.Fatal("revoked scope readable", r.Code)
	}
}

func TestExplorerSavedViewsStayPrivateWhenHostAccessChanges(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	const path = "/api/inventory/explorer/views"
	const body = `{"name":"Application overview","serverId":"dev","mode":"graph","layer":"applications","state":"all","groupBy":"subnet","zoom":120}`
	if r := policyRequest(disabled, cookie, "GET", path, ""); r.Code != 404 {
		t.Fatal("feature enabled implicitly", r.Code)
	}
	for _, test := range []struct {
		body string
		code int
	}{
		{strings.Replace(body, `"dev"`, `"prod"`, 1), 404},
		{strings.Replace(body, `"subnet"`, `"new-mode"`, 1), 400},
		{strings.TrimSuffix(body, "}") + `,"userId":"other"}`, 400},
	} {
		r := policyRequest(router, cookie, "POST", path, test.body)
		if r.Code != test.code {
			t.Fatalf("save response = %d %s, want %d", r.Code, r.Body, test.code)
		}
	}
	r := policyRequest(router, cookie, "POST", path, body)
	var saved inventory.ExplorerView
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &saved) != nil || saved.ID == "" || saved.GroupBy != "subnet" || saved.Layer != "applications" || saved.Zoom != 120 {
		t.Fatalf("save view: %d %s", r.Code, r.Body)
	}
	if r := policyRequest(router, cookie, "POST", path, strings.Replace(body, "Application overview", "application overview", 1)); r.Code != 409 {
		t.Fatal("duplicate name accepted", r.Code, r.Body)
	}
	other := models.User{ID: "other", Username: "other", DisplayName: "Other", Status: "active", PasswordHash: "fixture"}
	if err := database.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	private := saved
	private.ID, private.ActorID = "other-view", other.ID
	if err := database.Create(&private).Error; err != nil {
		t.Fatal(err)
	}
	read := func() []inventory.ExplorerView {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path, "")
		var views []inventory.ExplorerView
		if r.Code != 200 || r.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(r.Body.Bytes(), &views) != nil || len(views) != 1 || views[0].ID != saved.ID {
			t.Fatalf("list private views: %d %s", r.Code, r.Body)
		}
		return views
	}
	if views := read(); views[0].Unavailable || views[0].Name != saved.Name || views[0].ServerID != "dev" || views[0].Layer != saved.Layer {
		t.Fatalf("saved settings were lost: %+v", views)
	}
	if err := database.Exec("UPDATE role_grants SET scope_id='prod' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if views := read(); !views[0].Unavailable || views[0].Name != "" || views[0].ExplorerViewSettings != (inventory.ExplorerViewSettings{}) {
		t.Fatalf("revoked host settings were exposed: %+v", views)
	}
	for id, code := range map[string]int{private.ID: 404, saved.ID: 204} {
		if r := policyRequest(router, cookie, "DELETE", path+"/"+id, ""); r.Code != code {
			t.Fatalf("delete %s = %d, want %d", id, r.Code, code)
		}
	}
}

func TestExplorerGroupingOnlyUsesAuthorizedReportLabelsAndObservedPrefixes(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	const path = "/api/inventory/explorer"
	for i, address := range []struct {
		host, ip, state string
		bits            int
	}{
		{"dev", "10.0.2.43", "fresh", 24},
		{"dev", "2001:db8:12::7", "fresh", 64},
		{"dev", "fe80::1", "fresh", 64},
		{"dev", "10.0.3.43", "retired", 24},
		{"prod", "10.0.4.43", "fresh", 24},
	} {
		id := fmt.Sprintf("%064x", i+1)
		resource := inventory.Resource{ID: id, ServerID: address.host, Kind: "address", NaturalKey: address.ip, DisplayName: address.ip, Source: "fixture", DataState: address.state, LastVerifiedAt: time.Now()}
		if err := database.Create(&resource).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.Exec("INSERT INTO inventory_addresses(resource_id,interface_name,address,prefix_length,scope) VALUES(?,'eth0',?,?,'global')", id, address.ip, address.bits).Error; err != nil {
			t.Fatal(err)
		}
	}
	for host, env := range map[string]string{"dev": "staging", "prod": "HIDDEN-ENV"} {
		row := inventory.DocumentNotes{ServerID: host, Metadata: inventory.DocumentMetadata{Environment: env}, Notes: "HIDDEN-NOTES", Revision: 1, UpdatedAt: time.Now()}
		if err := database.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(environment string) {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path, "")
		var page inventory.ExplorerPage
		if r.Code != 200 || strings.Contains(r.Body.String(), "HIDDEN") || strings.Contains(r.Body.String(), "10.0.4.") || json.Unmarshal(r.Body.Bytes(), &page) != nil || len(page.Hosts) != 1 || page.Hosts[0].Environment != environment {
			t.Fatalf("grouping scope: %d %s", r.Code, r.Body)
		}
		if len(page.Relationships) != 0 || len(page.Items) != 4 {
			t.Fatalf("unexpected grouping observations: %+v", page)
		}
		for i, expected := range []string{"10.0.2.0/24", "2001:db8:12::/64", "", ""} {
			if page.Items[i].Subnet != expected {
				t.Errorf("subnet = %q, want %q", page.Items[i].Subnet, expected)
			}
		}
	}
	read("staging")
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
		t.Fatal(err)
	}
	read("")
}

func TestExplorerRequiresIntersectingHostPermissions(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	// Each collection permission is present, but on different hosts.
	for _, statement := range []string{
		"DELETE FROM role_permissions WHERE role_id='viewer' AND permission_key='servers.read'",
		"INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at) VALUES('host-reader',?,'user','ansible-inventory','server','prod','fixture',CURRENT_TIMESTAMP)",
	} {
		var err error
		if strings.Contains(statement, "?") {
			err = database.Exec(statement, actor).Error
		} else {
			err = database.Exec(statement).Error
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	response := policyRequest(router, cookie, "GET", "/api/inventory/explorer", "")
	var page inventory.ExplorerPage
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Hosts) != 0 || len(page.Items) != 0 {
		t.Fatal("permissions from different hosts combined", response.Code, response.Body.String())
	}
	for _, host := range []string{"dev", "prod"} {
		if r := policyRequest(router, cookie, "GET", "/api/inventory/explorer?serverId="+host, ""); r.Code != 404 {
			t.Fatal("partially authorized host exposed", host, r.Code)
		}
	}
}
