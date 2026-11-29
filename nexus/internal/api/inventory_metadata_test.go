package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
)

func TestReportMetadataSharesRevisionHistoryAndPreservesLegacyWriters(t *testing.T) {
	for _, asset := range []bool{false, true} {
		name := "host"
		if asset {
			name = "asset"
		}
		t.Run(name, func(t *testing.T) {
			database, _, cookie, _ := rbacFixture(t, "admin", "server", "dev")
			router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
			path := "/api/servers/dev/inventory/documentation"
			if asset {
				id := strings.Repeat("a", 64)
				if err := database.Create(&inventory.Resource{ID: id, ServerID: "dev", Kind: "service", DisplayName: "demo.service", Source: "systemd", DataState: "stale"}).Error; err != nil {
					t.Fatal(err)
				}
				if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub)VALUES(?,'demo.service','loaded','active','running')", id).Error; err != nil {
					t.Fatal(err)
				}
				path = "/api/servers/dev/inventory/resources/" + id + "/documentation"
			}
			metadata := inventory.DocumentMetadata{Summary: "![external](https://example.test/pixel)", Purpose: "Internal notes\nCheck health before opening traffic.", Owner: "Platform team", Environment: "staging", Tags: "notes, internal"}
			save := func(revision int, notes string, details *inventory.DocumentMetadata, want int) inventory.DocumentNotes {
				t.Helper()
				input := map[string]any{"revision": revision, "notes": notes}
				if details != nil {
					input["metadata"] = details
				}
				body, _ := json.Marshal(input)
				r := policyRequest(router, cookie, "PUT", path, string(body))
				if r.Code != want {
					t.Fatal("save", r.Code, r.Body.String())
				}
				var result inventory.DocumentNotes
				if want == 200 && json.Unmarshal(r.Body.Bytes(), &result) != nil {
					t.Fatal("invalid manual report response")
				}
				return result
			}
			if got := save(0, "Keep the runbook.", &metadata, 200); got.Revision != 1 || got.Metadata != metadata {
				t.Fatal("manual details not saved", got)
			}
			if got := save(1, "Legacy client note edit.", nil, 200); got.Metadata != metadata || got.Revision != 2 {
				t.Fatal("legacy writer discarded manual details", got)
			}
			if got := save(2, "Legacy client note edit.", &metadata, 200); got.Revision != 2 {
				t.Fatal("identical edit created history", got)
			}
			changed := metadata
			changed.Owner = "Operations team"
			if got := save(2, "Legacy client note edit.", &changed, 200); got.Revision != 3 || got.Metadata.Owner != changed.Owner {
				t.Fatal("metadata-only edit lost", got)
			}
			save(2, "Stale overwrite", &metadata, 409)
			read := func() inventory.Document {
				t.Helper()
				r := policyRequest(router, cookie, "GET", path, "")
				var report inventory.Document
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &report) != nil {
					t.Fatal("report", r.Code)
				}
				return report
			}
			before := read()
			if before.Notes.Metadata != changed || !strings.Contains(before.Markdown, "## Manual details") || strings.Contains(before.Markdown, "![external]") {
				t.Fatal("report lost labels or left active Markdown", before.Markdown)
			}
			if after := read(); after.Markdown != before.Markdown || after.Notes != before.Notes {
				t.Fatal("regeneration changed manual sections")
			}
			for _, revision := range []string{"1", "2"} {
				r := policyRequest(router, cookie, "GET", path+"/revisions?revision="+revision, "")
				var history inventory.DocumentHistory
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &history) != nil || history.Selected == nil || history.Selected.Metadata != metadata {
					t.Fatal("history lost manual details", r.Code, r.Body.String())
				}
			}
			if got := save(3, "Legacy client note edit.", &inventory.DocumentMetadata{}, 200); got.Metadata != (inventory.DocumentMetadata{}) || got.Revision != 4 {
				t.Fatal("explicit empty fields did not clear labels", got)
			}
			for _, body := range []string{
				`{"notes":"bad","revision":4,"metadata":{"owner":"line\nbreak"}}`,
				`{"notes":"bad","revision":4,"metadata":{"environment":"\u202econtrol"}}`,
				`{"notes":"bad","revision":4,"metadata":{"purpose":"\u0000"}}`,
				`{"notes":"bad","revision":4,"metadata":{"unknown":"field"}}`,
				`{"notes":"bad","revision":4,"metadata":{"tags":true}}`,
				`{"notes":"bad","revision":4,"metadata":{"owner":"` + strings.Repeat("a", 129) + `"}}`,
			} {
				if r := policyRequest(router, cookie, "PUT", path, body); r.Code != 400 {
					t.Fatal("invalid metadata accepted", r.Code)
				}
			}
			if got := read(); got.Notes.Revision != 4 || got.Notes.Metadata != (inventory.DocumentMetadata{}) {
				t.Fatal("rejected request modified report", got.Notes)
			}
			if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.edit'").Error; err != nil {
				t.Fatal(err)
			}
			save(4, "Denied edit", &metadata, 403)
		})
	}
}
