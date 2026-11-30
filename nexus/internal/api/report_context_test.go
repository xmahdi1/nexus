package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func TestReportContextScopesEveryHopBeforeLimitsAndPreservesRootNotes(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	if err := database.Transaction(func(tx *gorm.DB) error { return features.Update(tx, 2, features.Inventory, true, actor) }); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(database, &config.Config{}, nil, nil)
	root, member, volume, foreign, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)
	for _, r := range []inventory.Resource{
		{ID: root, ServerID: "dev", Kind: "compose_project", DisplayName: "calendar", Source: "docker", DataState: "fresh", LastVerifiedAt: time.Now()},
		{ID: member, ServerID: "dev", Kind: "container", DisplayName: "calendar-web", Source: "docker", DataState: "fresh", LastVerifiedAt: time.Now()},
		{ID: volume, ServerID: "dev", Kind: "docker_volume", DisplayName: "shared-data", Source: "docker-volume", DataState: "fresh", LastVerifiedAt: time.Now()},
		{ID: foreign, ServerID: "prod", Kind: "container", DisplayName: "HIDDEN-PROD-MEMBER", Source: "docker", DataState: "fresh", LastVerifiedAt: time.Now()},
		{ID: other, ServerID: "dev", Kind: "container", DisplayName: "unclassified-neighbor", Source: "docker", DataState: "fresh", LastVerifiedAt: time.Now()},
	} {
		r.NaturalKey = r.ID
		if err := database.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Exec("INSERT INTO inventory_compose_projects(resource_id,name)VALUES(?,'calendar')", root).Error; err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{member, foreign, other} {
		image := "calendar:1"
		if id == other {
			image = "UNCLASSIFIED-PRIVATE-FACT"
		}
		if err := database.Exec("INSERT INTO inventory_containers(resource_id,engine_id,image,state,image_id,health,compose_project)VALUES(?,?,?,'running','','','calendar')", id, id, image).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Exec("INSERT INTO inventory_docker_volumes(resource_id,name,driver,scope)VALUES(?,'shared-data','local','local')", volume).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("INSERT INTO inventory_asset_documents(resource_id,revision,notes,updated_at)VALUES(?,1,'NEIGHBOR-PRIVATE-NOTES',CURRENT_TIMESTAMP)", member).Error; err != nil {
		t.Fatal(err)
	}
	put := func(id, from, to, kind, source, run string) {
		t.Helper()
		if err := database.Create(&inventory.Relationship{ID: id, ServerID: "dev", SourceID: from, TargetID: to, Kind: kind, Source: source, DataState: "fresh", LastVerifiedAt: time.Now(), LastRunID: run}).Error; err != nil {
			t.Fatal(err)
		}
	}
	// These sort before the valid links. Foreign or unclassified edges must
	// neither consume the context budget nor disclose neighboring facts.
	for i := 0; i < 110; i++ {
		put(fmt.Sprintf("%064x", i+1), foreign, root, "belongs_to_project", "docker", "")
		put(fmt.Sprintf("%064x", i+201), root, other, "unclassified", "docker", "")
	}
	if err := database.Create(&inventory.Run{ID: "FOREIGN-RUN-ID", ServerID: "prod", Status: "denied", Warning: "HIDDEN-RUN-WARNING", StartedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	put(strings.Repeat("f", 63)+"1", member, root, "belongs_to_project", "docker", "FOREIGN-RUN-ID")
	put(strings.Repeat("f", 63)+"2", member, volume, "mounts_volume", "docker", "")
	put(strings.Repeat("f", 63)+"3", foreign, volume, "mounts_volume", "docker", "")
	put(strings.Repeat("f", 63)+"4", member, foreign, "uses_image", "docker", "")
	path := "/api/servers/dev/inventory/resources/" + root + "/documentation"
	const notes = `{"notes":"Runbook: verify backup before maintenance.","revision":0,"metadata":{"summary":"Calendar application","purpose":"Team scheduling","owner":"Lab team","environment":"lab","tags":"calendar"}}`
	if r := policyRequest(router, cookie, "PUT", path, notes); r.Code != 200 {
		t.Fatal("notes save", r.Code, r.Body)
	}
	read := func() inventory.AssetDocument {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path, "")
		var report inventory.AssetDocument
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &report) != nil {
			t.Fatal(r.Code, r.Body)
		}
		for _, marker := range []string{"HIDDEN-PROD-MEMBER", foreign, "HIDDEN-RUN-STATUS", "HIDDEN-RUN-WARNING", "FOREIGN-RUN-ID", "UNCLASSIFIED-PRIVATE-FACT", "NEIGHBOR-PRIVATE-NOTES"} {
			if strings.Contains(r.Body.String(), marker) {
				t.Fatal("report context disclosed forbidden data", marker)
			}
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("context report cacheable")
		}
		return report
	}
	report := read()
	if report.Context == nil || report.Context.Limited || len(report.Context.Resources) != 2 || len(report.Context.Relationships) != 2 || report.Notes.Revision != 1 {
		t.Fatal("scope/filter applied after context budget or notes lost", report)
	}
	if r := policyRequest(router, cookie, "PUT", path, notes); r.Code != 409 {
		t.Fatal("stale edit accepted", r.Code)
	}
	if again := read(); again.Markdown != report.Markdown || again.Notes != report.Notes {
		t.Fatal("refresh/stale edit changed saved content")
	}
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 403 || strings.Contains(r.Body.String(), "calendar-web") {
		t.Fatal("revoked export still returned context", r.Code)
	}
}
