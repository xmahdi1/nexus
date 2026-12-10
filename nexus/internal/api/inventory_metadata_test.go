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
			sections := inventory.DocumentSections{
				AccessNotes: "Use the lab console.\n<img src=x onerror=alert(1)>", MaintenanceWindows: "Sunday 02:00 UTC",
				KnownIssues: "Restart may need two minutes.", DisasterRecovery: "Restore the last verified snapshot.",
			}
			save := func(revision int, notes string, details *inventory.DocumentMetadata, want int, extra ...inventory.DocumentSections) inventory.DocumentNotes {
				t.Helper()
				input := map[string]any{"revision": revision, "notes": notes}
				if details != nil {
					input["metadata"] = details
				}
				if len(extra) != 0 {
					input["sections"] = extra[0]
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
			if got := save(0, "Keep the runbook.", &metadata, 200, sections); got.Revision != 1 || got.Metadata != metadata || got.Sections != sections {
				t.Fatal("manual details not saved", got)
			}
			if got := save(1, "Legacy client note edit.", nil, 200); got.Metadata != metadata || got.Sections != sections || got.Revision != 2 {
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
			if before.Notes.Sections != sections || !strings.Contains(before.Markdown, "## Access notes\n\n    Use the lab console.\n    <img") ||
				!strings.Contains(before.Markdown, "## Disaster recovery\n\n    Restore the last verified snapshot.") {
				t.Fatal("report lost structured sections or exported active markup", before.Markdown)
			}
			if after := read(); after.Markdown != before.Markdown || after.Notes != before.Notes {
				t.Fatal("regeneration changed manual sections")
			}
			for _, revision := range []string{"1", "2"} {
				r := policyRequest(router, cookie, "GET", path+"/revisions?revision="+revision, "")
				var history inventory.DocumentHistory
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &history) != nil || history.Selected == nil || history.Selected.Metadata != metadata || history.Selected.Sections != sections {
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
			if got := read(); got.Notes.Revision != 4 || got.Notes.Metadata != (inventory.DocumentMetadata{}) || got.Notes.Sections != sections {
				t.Fatal("rejected request modified report", got.Notes)
			}
			if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
				t.Fatal(err)
			}
			denial := policyRequest(router, cookie, "PUT", path, "{\"notes\":\"Legacy client note edit.\",\"revision\":4}")
			if denial.Code != 403 || strings.Contains(denial.Body.String(), sections.DisasterRecovery) {
				t.Fatal("editing without export exposed the report", denial.Code, denial.Body.String())
			}
			if err := database.Exec("INSERT INTO role_permissions(role_id,permission_key) VALUES('admin','inventory.export')").Error; err != nil {
				t.Fatal(err)
			}
			if got := read(); got.Notes.Revision != 4 || got.Notes.Sections != sections {
				t.Fatal("denied edit changed the report", got.Notes)
			}
			save(4, "Legacy client note edit.", nil, 400, inventory.DocumentSections{KnownIssues: strings.Repeat("é", 4097)})
			if got := save(4, "Legacy client note edit.", nil, 200, inventory.DocumentSections{}); got.Revision != 5 || got.Sections != (inventory.DocumentSections{}) {
				t.Fatal("section-only update did not clear the fields", got)
			}
			save(4, "Legacy client note edit.", nil, 409, sections)
			if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.edit'").Error; err != nil {
				t.Fatal(err)
			}
			save(5, "Denied edit", &metadata, 403, sections)
		})
	}
}
