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

func TestInventoryPolicyScopeValidationRevisionAndNoImplicitScan(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	enabled := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	const path = "/api/servers/dev/inventory/policy"
	const input = `{"enabled":true,"pfsenseNetwork":true,"pfsenseSources":{"unbound":true,"filter":true},"intervalMinutes":5,"freshnessMinutes":60,"retentionDays":0,"revision":0}`
	if response := policyRequest(disabled, cookie, "PUT", path, input); response.Code != 404 {
		t.Fatal(response.Code, response.Body.String())
	}
	for _, method := range []string{"GET", "PUT"} {
		if response := policyRequest(enabled, cookie, method, "/api/servers/prod/inventory/policy", input); response.Code != 404 {
			t.Fatal("scope", response.Code)
		}
	}
	response := policyRequest(enabled, cookie, "GET", path, "")
	var initial inventory.Policy
	if err := json.Unmarshal(response.Body.Bytes(), &initial); err != nil || response.Code != 200 || initial.Enabled || initial.PFSenseNetwork || initial.Revision != 0 || initial.RetentionDays != 0 {
		t.Fatal(response.Code, initial, err)
	}
	for _, body := range []string{`{}`, strings.Replace(input, `"intervalMinutes":5`, `"intervalMinutes":1`, 1), strings.Replace(input, `"retentionDays":0`, `"retentionDays":3651`, 1), strings.Replace(input, `"freshnessMinutes":60`, `"freshnessMinutes":10081`, 1), strings.Replace(input, `"revision":0`, `"actorId":"other","revision":0`, 1), input + `{}`} {
		if response := policyRequest(enabled, cookie, "PUT", path, body); response.Code != 400 {
			t.Fatal("invalid accepted", body, response.Code, response.Body.String())
		}
	}
	response = policyRequest(enabled, cookie, "PUT", path, input)
	var saved inventory.Policy
	if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil || response.Code != 200 || !saved.PFSenseNetwork ||
		!saved.PFSenseSources.Unbound || !saved.PFSenseSources.Filter || saved.PFSenseSources.KeaIPv4 ||
		saved.Revision != 1 || saved.ActorID != actor || time.Until(saved.NextRunAt) < 4*time.Minute {
		t.Fatal(response.Code, response.Body.String(), err)
	}
	if response := policyRequest(enabled, cookie, "PUT", path, input); response.Code != 409 {
		t.Fatal("stale revision", response.Code, response.Body.String())
	}
	oldClient := strings.Replace(input, `"pfsenseSources":{"unbound":true,"filter":true},`, "", 1)
	response = policyRequest(enabled, cookie, "PUT", path, strings.Replace(oldClient, `"revision":0`, `"revision":1`, 1))
	if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil || response.Code != 200 ||
		!saved.PFSenseSources.Unbound || !saved.PFSenseSources.Filter || saved.Revision != 2 {
		t.Fatal("older payload lost appliance source settings", response.Code, err)
	}
	if err := database.Exec("INSERT INTO server_groups(id,name,require_mfa,created_at)VALUES('protected','Protected',1,CURRENT_TIMESTAMP)").Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("INSERT INTO server_group_members(group_id,server_id)VALUES('protected','dev')").Error; err != nil {
		t.Fatal(err)
	}
	if response := policyRequest(enabled, cookie, "PUT", path, strings.Replace(input, `"revision":0`, `"revision":2`, 1)); response.Code != 422 {
		t.Fatal("protected schedule enabled", response.Code, response.Body.String())
	}
	var count int64
	database.Model(&inventory.Run{}).Count(&count)
	if count != 0 {
		t.Fatal("save or GET opened collector")
	}
	// A stale tab cannot change the policy after its actor grant is revoked.
	if err := database.Exec("UPDATE role_grants SET role_id='viewer' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if response := policyRequest(enabled, cookie, "PUT", path, strings.Replace(input, `"revision":0`, `"revision":2`, 1)); response.Code != 403 {
		t.Fatal("revoked policy save", response.Code)
	}
	if response := policyRequest(enabled, cookie, "GET", path, ""); response.Code != 200 {
		t.Fatal("reader cannot inspect settings", response.Code)
	}
}

func TestInventoryFeatureFlagScopeAndNoImplicitRemoteCollection(t *testing.T) {
	database, router, cookie, _ := rbacFixture(t, "viewer", "server", "dev")
	if response := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory", ""); response.Code != 404 {
		t.Fatal("preview enabled by default", response.Code)
	}
	enabled := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	if response := policyRequest(enabled, cookie, "GET", "/api/servers/dev/inventory", ""); response.Code != 200 {
		t.Fatal("scoped reader failed", response.Code, response.Body.String())
	}
	if response := policyRequest(enabled, cookie, "GET", "/api/servers/prod/inventory", ""); response.Code != 404 {
		t.Fatal("cross-scope inventory readable")
	}
	if response := policyRequest(enabled, cookie, "POST", "/api/servers/dev/inventory/discover", `{}`); response.Code != 403 {
		t.Fatal("Viewer collected remotely")
	}
	for _, method := range []string{"GET", "PUT"} {
		if response := policyRequest(enabled, cookie, method, "/api/servers/dev/inventory/documentation", ""); response.Code != 403 {
			t.Fatal("viewer accessed documentation without its specific permission", method, response.Code)
		}
	}
	if response := policyRequest(enabled, cookie, "GET", "/api/servers/dev/inventory?limit=10000", ""); response.Code != 400 {
		t.Fatal("unbounded page")
	}
	for _, path := range []string{"history", "relationships"} {
		if response := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory/"+path, ""); response.Code != 404 {
			t.Fatal("feature flag bypass", path, response.Code)
		}
		if response := policyRequest(enabled, cookie, "GET", "/api/servers/dev/inventory/"+path, ""); response.Code != 200 {
			t.Fatal("reader denied", path, response.Code, response.Body.String())
		}
		if response := policyRequest(enabled, cookie, "GET", "/api/servers/prod/inventory/"+path, ""); response.Code != 404 {
			t.Fatal("cross-server data", path, response.Code)
		}
		if response := policyRequest(enabled, cookie, "GET", "/api/servers/dev/inventory/"+path+"?limit=10000", ""); response.Code != 400 {
			t.Fatal("unbounded page", path, response.Code)
		}
	}
	if response := policyRequest(enabled, cookie, "GET", "/api/servers/dev/inventory?after=bad", ""); response.Code != 400 {
		t.Fatal("invalid resource cursor accepted", response.Code)
	}
	for _, query := range []string{"history?before=-1", "history?resourceId=bad", "relationships?after=bad"} {
		if response := policyRequest(enabled, cookie, "GET", "/api/servers/dev/inventory/"+query, ""); response.Code != 400 {
			t.Fatal("invalid cursor accepted", query, response.Code)
		}
	}
	var count int64
	database.Model(&inventory.Run{}).Count(&count)
	if count != 0 {
		t.Fatal("GET triggered discovery")
	}
}

func TestInventoryDocumentationScopeRevisionAndSafeRegeneration(t *testing.T) {
	database, disabled, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	enabled := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	const path = "/api/servers/dev/inventory/documentation"
	if response := policyRequest(disabled, cookie, "GET", path, ""); response.Code != 404 {
		t.Fatal("feature flag bypass", response.Code)
	}
	if response := policyRequest(enabled, cookie, "GET", "/api/servers/prod/inventory/documentation", ""); response.Code != 404 {
		t.Fatal("cross-server report disclosure", response.Code)
	}
	if response := policyRequest(enabled, cookie, "PUT", "/api/servers/prod/inventory/documentation", `{"notes":"other","revision":0}`); response.Code != 404 {
		t.Fatal("cross-server notes update", response.Code)
	}
	if response := policyRequest(enabled, cookie, "PUT", path, `{"revision":0}`); response.Code != 400 {
		t.Fatal("missing notes accepted", response.Code)
	}
	if err := database.Exec("UPDATE servers SET name=?, username=? WHERE id='dev'", "host\n![image](https://example.invalid/img)", "private-ssh-user").Error; err != nil {
		t.Fatal(err)
	}
	response := policyRequest(enabled, cookie, "PUT", path, `{"notes":"Restart after the maintenance window.","revision":0}`)
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	if response := policyRequest(enabled, cookie, "PUT", path, `{"notes":"Stale tab overwrite","revision":0}`); response.Code != 409 {
		t.Fatal("stale edit accepted", response.Code)
	}
	read := func() inventory.Document {
		t.Helper()
		var report inventory.Document
		response := policyRequest(enabled, cookie, "GET", path, "")
		err := json.Unmarshal(response.Body.Bytes(), &report)
		if response.Code != 200 || err != nil {
			t.Fatal(response.Code, err, response.Body.String())
		}
		if report.Notes.Revision != 1 || report.Notes.Notes != "Restart after the maintenance window." ||
			!strings.Contains(report.Markdown, report.Notes.Notes) ||
			strings.Contains(report.Markdown, "![image]") ||
			strings.Contains(response.Body.String(), "private-ssh-user") {
			t.Fatal("wrong documentation content", report)
		}
		return report
	}
	before := read()
	if after := read(); after.Markdown != before.Markdown {
		t.Fatal("unchanged inputs generated different Markdown")
	}
	if err := database.Exec(`INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state)
		VALUES('discovered-host','dev','host','registered-host','test-host','ssh','fingerprint',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh')`).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec(`INSERT INTO inventory_hosts(resource_id,hostname,os,kernel) VALUES('discovered-host','test-host','Linux','test-kernel')`).Error; err != nil {
		t.Fatal(err)
	}
	if after := read(); !strings.Contains(after.Markdown, "kernel test-kernel") || after.Markdown == before.Markdown || len(after.Resources) != 1 {
		t.Fatal("regenerated report missing observations", after)
	}
}

func TestAssetDocumentationScopeAndSavedRevisions(t *testing.T) {
	database, disabled, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	assetID, relatedID, hiddenID := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	old := time.Now().UTC().Add(-time.Hour)
	asset := inventory.Resource{
		ID: assetID, ServerID: "dev", Kind: "service", NaturalKey: "not-for-export", Fingerprint: "internal-digest",
		DisplayName: "App\n![x](https://example.invalid/img)", Source: "services", DataState: "fresh", LastVerifiedAt: old,
	}
	related := inventory.Resource{ID: relatedID, ServerID: "dev", Kind: "service", NaturalKey: "related", DisplayName: "related", DataState: "fresh"}
	hidden := inventory.Resource{ID: hiddenID, ServerID: "prod", Kind: "service", NaturalKey: "hidden", DisplayName: "hidden-prod", DataState: "fresh"}
	for _, row := range []inventory.Resource{asset, related, hidden} {
		if err := database.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub) VALUES(?,?,'loaded','active','running')",
			row.ID, row.DisplayName).Error; err != nil {
			t.Fatal(err)
		}
	}
	for id, target := range map[string]string{"visible": related.ID, "cross-host": hidden.ID} {
		link := inventory.Relationship{
			ID: id, ServerID: "dev", SourceID: asset.ID, TargetID: target, Kind: "depends_on",
			Source: "services", DataState: "fresh", LastVerifiedAt: old,
		}
		if err := database.Create(&link).Error; err != nil {
			t.Fatal(err)
		}
	}
	const root = "/api/servers/"
	const resources = "/inventory/resources/"
	path := root + "dev" + resources + assetID + "/documentation"
	if r := policyRequest(disabled, cookie, "GET", path, ""); r.Code != 404 {
		t.Fatal("disabled report accessible", r.Code)
	}
	const first = `{"notes":"Run the staging checklist.","revision":0}`
	for _, denied := range []string{
		root + "prod" + resources + hiddenID + "/documentation",
		root + "dev" + resources + hiddenID + "/documentation",
		root + "dev" + resources + "invalid" + "/documentation",
	} {
		for _, method := range []string{"GET", "PUT"} {
			if r := policyRequest(router, cookie, method, denied, first); r.Code != 404 {
				t.Fatal("out-of-scope asset request", method, denied, r.Code)
			}
		}
	}
	if r := policyRequest(router, cookie, "PUT", path, first); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if r := policyRequest(router, cookie, "PUT", path, first); r.Code != 409 {
		t.Fatal("stale revision accepted", r.Code)
	}
	const latest = "Inspect the rollout logs."
	const second = `{"notes":"` + latest + `","revision":1}`
	if r := policyRequest(router, cookie, "PUT", path, second); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	read := func() inventory.AssetDocument {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path, "")
		var report inventory.AssetDocument
		if err := json.Unmarshal(r.Body.Bytes(), &report); r.Code != 200 || err != nil {
			t.Fatal(r.Code, err, r.Body.String())
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("report may be cached")
		}
		for _, forbidden := range []string{"not-for-export", "internal-digest", "hidden-prod", hiddenID} {
			if strings.Contains(r.Body.String(), forbidden) {
				t.Fatal("report disclosed an internal or unrelated value", forbidden)
			}
		}
		return report
	}
	report := read()
	if report.Notes.Revision != 2 || report.Notes.Notes != latest || !strings.Contains(report.Markdown, latest) ||
		strings.Contains(report.Markdown, "![x]") || len(report.Resources) != 1 || report.Resources[0].DataState != "stale" ||
		len(report.Relationships) != 1 || report.Relationships[0].TargetID != relatedID || report.Relationships[0].DataState != "stale" {
		t.Fatal("incorrect scope, freshness, revision, or Markdown", report)
	}
	if again := read(); again.Markdown != report.Markdown {
		t.Fatal("same observations and notes yielded different Markdown")
	}
	if err := database.Model(&inventory.Resource{}).Where("id=?", assetID).Update("display_name", "Renamed app").Error; err != nil {
		t.Fatal(err)
	}
	if renamed := read(); renamed.Notes != report.Notes || !strings.Contains(renamed.Markdown, "Renamed app") {
		t.Fatal("refresh lost manual notes or the new asset name", renamed)
	}
	var history []string
	if err := database.Table("inventory_asset_documents").Where("resource_id=?", assetID).Order("revision").Pluck("notes", &history).Error; err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0] != "Run the staging checklist." || history[1] != latest {
		t.Fatal("revision history discarded", history)
	}
	revisions := path + "/revisions"
	if r := policyRequest(router, cookie, "GET", revisions+"?revision=1", ""); r.Code != 200 ||
		!strings.Contains(r.Body.String(), history[0]) || strings.Contains(r.Body.String(), latest) {
		t.Fatal("asset comparison loaded the wrong notes", r.Code, r.Body.String())
	}
	if r := policyRequest(router, cookie, "GET", root+"dev"+resources+hiddenID+"/documentation/revisions", ""); r.Code != 404 {
		t.Fatal("unrelated asset history accessible", r.Code)
	}
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.edit'").Error; err != nil {
		t.Fatal(err)
	}
	read()
	if r := policyRequest(router, cookie, "PUT", path, second); r.Code != 403 {
		t.Fatal("write without edit permission", r.Code)
	}
	if err := database.Exec("DELETE FROM role_permissions WHERE role_id='admin' AND permission_key='inventory.export'").Error; err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{path, revisions + "?revision=1"} {
		if r := policyRequest(router, cookie, "GET", route, ""); r.Code != 403 {
			t.Fatal("report or history available without export permission", r.Code, route)
		}
	}
}

func TestHostDocumentHistoryPagination(t *testing.T) {
	database, disabled, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	const doc = "/api/servers/dev/inventory/documentation"
	const history = doc + "/revisions"
	for i := 1; i <= 23; i++ {
		payload := fmt.Sprintf(`{"notes":"Runbook line %d","revision":%d}`, i, i-1)
		if r := policyRequest(router, cookie, "PUT", doc, payload); r.Code != 200 {
			t.Fatal(r.Code, r.Body.String())
		}
	}
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"notes":"Obsolete draft","revision":22}`, 409},
		{`{"notes":"Runbook line 23","revision":23}`, 200},
	} {
		if r := policyRequest(router, cookie, "PUT", doc, tc.body); r.Code != tc.code {
			t.Fatal(r.Code, r.Body.String())
		}
	}
	read := func(query string) inventory.DocumentHistory {
		t.Helper()
		r := policyRequest(router, cookie, "GET", history+query, "")
		var result inventory.DocumentHistory
		if err := json.Unmarshal(r.Body.Bytes(), &result); r.Code != 200 || err != nil {
			t.Fatal(r.Code, err, r.Body.String())
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("revision may be cached")
		}
		return result
	}
	if first := read(""); len(first.Items) != 20 || first.Items[0].Revision != 23 || first.Before != 4 || first.Selected != nil {
		t.Fatal("history page is out of sequence or unbounded", first)
	}
	if older := read("?before=4"); len(older.Items) != 3 || older.Items[0].Revision != 3 || older.Items[2].Revision != 1 || older.Before != 0 {
		t.Fatal("history paging lost older revisions", older)
	}
	if old := read("?revision=1"); old.Selected == nil || old.Selected.Revision != 1 ||
		old.Selected.Notes != "Runbook line 1" || len(old.Items) != 0 || old.Selected.UpdatedAt.IsZero() {
		t.Fatal("exact revision unavailable", old)
	}
	if r := policyRequest(disabled, cookie, "GET", history, ""); r.Code != 404 {
		t.Fatal("history bypassed feature flag", r.Code)
	}
	for _, query := range []string{"?before=-1", "?revision=0", "?before=2&revision=1", "?revision=1&revision=2"} {
		if r := policyRequest(router, cookie, "GET", history+query, ""); r.Code != 400 {
			t.Fatal("invalid revision query accepted", query, r.Code)
		}
	}
	if r := policyRequest(router, cookie, "GET", history+"?revision=24", ""); r.Code != 404 {
		t.Fatal("unsaved revision was returned", r.Code)
	}
	if r := policyRequest(router, cookie, "GET", "/api/servers/prod/inventory/documentation/revisions", ""); r.Code != 404 {
		t.Fatal("history available across hosts", r.Code)
	}
}
