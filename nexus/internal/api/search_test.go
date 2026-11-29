package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestInventorySearchScopesMatchingContextAndMetadata(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	path := "/api/inventory/search"
	if r := policyRequest(disabled, cookie, "GET", path+"?q=calendar", ""); r.Code != 404 {
		t.Fatal("search feature enabled implicitly", r.Code)
	}
	anonymous := httptest.NewRecorder()
	router.ServeHTTP(anonymous, secureTestRequest("GET", path+"?q=calendar", nil))
	if anonymous.Code != 401 {
		t.Fatal("anonymous search", anonymous.Code)
	}
	if err := database.Exec("UPDATE servers SET private_key_enc='UNSEARCHABLE-MARKER',tags='homelab' WHERE id='dev'").Error; err != nil {
		t.Fatal(err)
	}
	ids := []string{fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2), fmt.Sprintf("%064x", 3)}
	for _, resource := range []inventory.Resource{
		{ID: strings.Repeat("0", 64), ServerID: "prod", Kind: "unsupported", NaturalKey: "hidden", DisplayName: "HIDDEN-NAME", DataState: "fresh"},
		{ID: ids[0], ServerID: "dev", Kind: "service", NaturalKey: "UNSEARCHABLE-MARKER", DisplayName: "Calendar", Source: "systemd", DataState: "fresh", LastVerifiedAt: time.Now()},
		{ID: ids[1], ServerID: "dev", Kind: "service", NaturalKey: "other", DisplayName: "Other", Source: "systemd", DataState: "fresh", LastVerifiedAt: time.Now()},
		{ID: ids[2], ServerID: "dev", Kind: "port", NaturalKey: "port", DisplayName: "HTTPS listener", Source: "ss", DataState: "fresh", LastVerifiedAt: time.Now().Add(-time.Hour)},
	} {
		if err := database.Create(&resource).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range ids[:2] {
		if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub)VALUES(?,?,'loaded','active','running')", id, []string{"calendar.service", "other.service"}[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Exec("INSERT INTO inventory_ports(resource_id,container_id,protocol,address,port,target_port,exposure)VALUES(?,'','tcp','192.0.2.20',443,8080,'observed')", ids[2]).Error; err != nil {
		t.Fatal(err)
	}
	for i, target := range []string{ids[2], strings.Repeat("0", 64)} {
		if err := database.Create(&inventory.Relationship{ID: fmt.Sprintf("%064x", i+10), ServerID: "dev", SourceID: ids[0], TargetID: target, Kind: "observed", Source: "fixture", DataState: "fresh", LastVerifiedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(query, cursor string, limit int) inventory.SearchPage {
		t.Helper()
		params := url.Values{"q": {query}, "cursor": {cursor}, "limit": {fmt.Sprint(limit)}}
		r := policyRequest(router, cookie, "GET", path+"?"+params.Encode(), "")
		var page inventory.SearchPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || strings.Contains(r.Body.String(), "HIDDEN") || strings.Contains(r.Body.String(), "prod") {
			t.Fatalf("search scope: %d %s", r.Code, r.Body.String())
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("search response is cacheable")
		}
		return page
	}
	page := read("calendar", "", 1)
	if len(page.Items) != 1 || page.Items[0].ID != ids[0] || len(page.Relationships) != 1 || page.Relationships[0].TargetName != "HTTPS listener" || len(page.Hosts) != 1 || page.Scanned != 2 || page.Next == "" {
		t.Fatal("scoped match/context/cursor", page)
	}
	next := page.Next
	page = read("CALENDAR", next, 1)
	if len(page.Items) != 0 || len(page.Hosts) != 0 || page.Scanned != 2 || page.Next != "" {
		t.Fatal("cursor repeated hosts/resources or lost nonmatches", page)
	}
	page = read("192.0.2.0/24", "", 25)
	if len(page.Items) != 1 || page.Items[0].ID != ids[2] || page.Items[0].DataState != "stale" || len(page.Hosts) != 1 || len(page.Hosts[0].MatchedFields) == 0 {
		t.Fatal("CIDR or freshness metadata", page)
	}
	page = read("homelab", "", 25)
	if len(page.Hosts) != 1 || page.Hosts[0].ID != "dev" || len(page.Hosts[0].MatchedFields) != 1 {
		t.Fatal("registered host tag search", page)
	}
	for _, query := range []string{"UNSEARCHABLE-MARKER", "%", "' OR 1=1 --", "no-match"} {
		page = read(query, "", 25)
		if len(page.Items) != 0 || len(page.Hosts) != 0 || page.Scanned != 4 || page.UnsupportedKinds != 0 {
			t.Fatal("secret/unscoped/wildcard match or leaked scan count", page)
		}
	}
	for _, query := range []string{"?q=", "?q=%00", "?q=" + strings.Repeat("x", 257), "?q=ok&limit=0", "?q=ok&limit=51", "?q=ok&limit=no", "?q=ok&cursor=bad", "?q=other&cursor=" + next} {
		if r := policyRequest(router, cookie, "GET", path+query, ""); r.Code != 400 {
			t.Fatal("invalid search accepted", r.Code)
		}
	}
	for _, host := range []string{"prod", "missing"} {
		if r := policyRequest(router, cookie, "GET", path+"?q=calendar&serverId="+host, ""); r.Code != 404 {
			t.Fatal("hidden/missing host distinguishable", r.Code)
		}
	}
	if err := database.Exec("DELETE FROM role_grants WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", path+"?q=calendar", ""); r.Code != 403 {
		t.Fatal("revoked search", r.Code)
	}
}

func TestInventorySearchContinuesPastEmptyWindow(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	resources := make([]inventory.Resource, 501)
	for i := range resources {
		resources[i] = inventory.Resource{ID: fmt.Sprintf("%064x", i+1), ServerID: "dev", Kind: "service", NaturalKey: fmt.Sprint(i), DisplayName: "ordinary", Source: "systemd", DataState: "fresh", LastVerifiedAt: time.Now()}
	}
	resources[500].DisplayName = "last-needle"
	if err := database.CreateInBatches(resources, 100).Error; err != nil {
		t.Fatal(err)
	}
	for _, resource := range resources {
		if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub)VALUES(?,'fixture.service','loaded','active','running')", resource.ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(cursor string) inventory.SearchPage {
		t.Helper()
		r := policyRequest(router, cookie, "GET", "/api/inventory/search?q=needle&cursor="+cursor, "")
		var page inventory.SearchPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
			t.Fatal("bounded search failed", r.Code)
		}
		return page
	}
	page := read("")
	if len(page.Items) != 0 || page.Scanned != 501 || page.Next == "" {
		t.Fatal("unfinished scan was presented as complete", page)
	}
	page = read(page.Next)
	if len(page.Items) != 1 || page.Items[0].ID != resources[500].ID || page.Scanned != 1 || page.Next != "" {
		t.Fatal("continuation lost a match beyond the first window", page)
	}
}

func TestInventorySearchPagesRegisteredHosts(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "viewer", "global", "")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	for i := range 101 {
		if err := database.Create(&models.Server{ID: fmt.Sprintf("z%03d", i), Name: "needle", Host: "192.0.2.1", Username: "fixture"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	cursor := ""
	for i := range 3 {
		r := policyRequest(router, cookie, "GET", "/api/inventory/search?q=needle&limit=50&cursor="+cursor, "")
		var page inventory.SearchPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
			t.Fatal("host search page", i, r.Code)
		}
		for _, host := range page.Hosts {
			if seen[host.ID] || len(host.MatchedFields) == 0 {
				t.Fatal("duplicate/nonmatching registered host", host.ID)
			}
			seen[host.ID] = true
		}
		cursor = page.Next
		if (i == 2) != (cursor == "") {
			t.Fatal("host completion cursor", i)
		}
	}
	if len(seen) != 101 {
		t.Fatal("registered hosts lost", len(seen))
	}
}
