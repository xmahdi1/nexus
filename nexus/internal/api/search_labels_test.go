package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func TestSearchLabelsAndLatestReportTagsKeepSeparateScopes(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	if err := database.Transaction(func(tx *gorm.DB) error { return features.Update(tx, 2, features.Inventory, true, actor) }); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(database, &config.Config{}, nil, nil)
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='viewer' AND permission_key='inventory.export'").Error; err != nil {
		t.Fatal(err)
	}
	for i, server := range []string{"dev", "dev", "prod"} {
		id := fmt.Sprintf("%064x", i+1)
		state := "fresh"
		if i == 1 {
			state = "retired"
		}
		if err := database.Create(&inventory.Resource{ID: id, ServerID: server, Kind: "service", NaturalKey: id, DisplayName: fmt.Sprintf("observation-%d", i), Source: "systemd", DataState: state, LastVerifiedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub)VALUES(?,'fixture.service','loaded','active','running')", id).Error; err != nil {
			t.Fatal(err)
		}
		label := []string{"Calendar frontend", "RETIRED-ONLY-LABEL", "HIDDEN-ONLY-LABEL"}[i]
		if err := database.Create(&inventory.ResourceLabel{ResourceID: id, Label: label, Revision: 1, UpdatedBy: "PRIVATE-LABEL-ACTOR", UpdatedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	id := fmt.Sprintf("%064x", 1)
	if err := database.Exec("INSERT INTO inventory_documents(server_id,notes,revision,updated_at,tags)VALUES('dev','PRIVATE-HOST-NOTES',1,CURRENT_TIMESTAMP,'HOST-REPORT-TAG')").Error; err != nil {
		t.Fatal(err)
	}
	for revision, tag := range []string{"OLD-REPORT-TAG", "CURRENT-REPORT-TAG"} {
		if err := database.Exec("INSERT INTO inventory_asset_documents(resource_id,revision,notes,updated_at,summary,purpose,owner,tags)VALUES(?,?,'PRIVATE-ASSET-NOTES',CURRENT_TIMESTAMP,'PRIVATE-SUMMARY','PRIVATE-PURPOSE','PRIVATE-OWNER',?)", id, revision+1, tag).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Create(&authorization.Role{ID: "search-export", Name: "Report tag export"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("INSERT INTO role_permissions(role_id,permission_key)VALUES('search-export','inventory.export')").Error; err != nil {
		t.Fatal(err)
	}
	grant := func(server string) {
		t.Helper()
		if err := database.Create(&authorization.Grant{ID: "search-export-" + server, PrincipalID: actor, PrincipalKind: "user", RoleID: "search-export", ScopeType: "server", ScopeID: server, CreatedBy: actor}).Error; err != nil {
			t.Fatal(err)
		}
	}
	// Export on another host must not combine with this host's inventory scope.
	grant("prod")
	read := func(query string) inventory.SearchPage {
		t.Helper()
		r := policyRequest(router, cookie, "GET", "/api/inventory/search?q="+url.QueryEscape(query), "")
		var page inventory.SearchPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
			t.Fatal(r.Code, r.Body)
		}
		page.Query = "" // The request query is deliberately echoed, not searched data.
		raw, _ := json.Marshal(page)
		for _, secret := range []string{"PRIVATE-HOST-NOTES", "PRIVATE-ASSET-NOTES", "PRIVATE-SUMMARY", "PRIVATE-PURPOSE", "PRIVATE-OWNER", "PRIVATE-LABEL-ACTOR", "HIDDEN-ONLY-LABEL"} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("search returned non-allowlisted/private values", secret)
			}
		}
		return page
	}
	page := read("calendar")
	if len(page.Items) != 1 || page.Items[0].SharedLabel != "Calendar frontend" || page.Items[0].ReportTags != "" || page.Items[0].MatchedFields[0] != "shared label" {
		t.Fatal("shared label hidden or private report tags returned", page)
	}
	for _, query := range []string{"CURRENT-REPORT-TAG", "HOST-REPORT-TAG", "RETIRED-ONLY-LABEL", "HIDDEN-ONLY-LABEL"} {
		page := read(query)
		if len(page.Items) != 0 || len(page.Hosts) != 0 {
			t.Fatal("label/tag scope leak", query, page)
		}
	}
	grant("dev")
	page = read("CURRENT-REPORT-TAG")
	if len(page.Items) != 1 || page.Items[0].ReportTags != "CURRENT-REPORT-TAG" || page.Items[0].MatchedFields[0] != "report tag" {
		t.Fatal("current authorized report tag missing", page)
	}
	page = read("HOST-REPORT-TAG")
	if len(page.Hosts) != 1 || page.Hosts[0].ReportTags != "HOST-REPORT-TAG" || len(page.Hosts[0].MatchedFields) != 1 || page.Hosts[0].MatchedFields[0] != "report tag" {
		t.Fatal("host report tag missing", page)
	}
	for _, query := range []string{"OLD-REPORT-TAG", "PRIVATE-HOST-NOTES", "PRIVATE-ASSET-NOTES", "PRIVATE-SUMMARY", "PRIVATE-PURPOSE", "PRIVATE-OWNER", "PRIVATE-LABEL-ACTOR"} {
		page := read(query)
		if len(page.Items) != 0 || len(page.Hosts) != 0 {
			t.Fatal("historical tags or other manual content searched", query, page)
		}
	}
	if err := database.Exec("DELETE FROM role_grants WHERE id='search-export-dev'").Error; err != nil {
		t.Fatal(err)
	}
	page = read("CURRENT-REPORT-TAG")
	if len(page.Items) != 0 {
		t.Fatal("revoked report tag still matched", page)
	}
	if len(read("calendar").Items) != 1 {
		t.Fatal("export revocation hid a shared inventory label")
	}
}

func TestSearchRechecksExportScopeForNonmatchingWindows(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	if err := database.Create(&inventory.Resource{ID: strings.Repeat("1", 64), ServerID: "dev", Kind: "host", NaturalKey: "registered-host", DisplayName: "fixture", Source: "ssh", DataState: "fresh"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("INSERT INTO inventory_hosts(resource_id,hostname,os,kernel)VALUES(?,'fixture','Fixture Linux','fixture')", strings.Repeat("1", 64)).Error; err != nil {
		t.Fatal(err)
	}
	revoked := false
	name := "test:search-export-revocation"
	if err := database.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		if !revoked && tx.Statement.Table == "inventory_resources" {
			revoked = true
			if err := tx.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
				tx.AddError(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Callback().Query().Remove(name) })
	r := policyRequest(router, cookie, "GET", "/api/inventory/search?q=no-such-match", "")
	if !revoked || r.Code != 404 || strings.Contains(r.Body.String(), "scanned") {
		t.Fatal("nonmatching window escaped export-scope recheck", revoked, r.Code, r.Body)
	}
}
