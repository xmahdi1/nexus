package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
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
