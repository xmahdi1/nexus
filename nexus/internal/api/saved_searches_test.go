package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
)

func TestSavedSearchesArePrivateAndRunWithCurrentScope(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	const path = "/api/inventory/searches"
	const body = `{"name":"Lab hosts","query":" name- "}`
	if r := policyRequest(disabled, cookie, "GET", path, ""); r.Code != 404 {
		t.Fatalf("disabled inventory listed saved searches: %d", r.Code)
	}
	for _, invalid := range []string{
		`{"name":"Lab hosts","query":"\nname-"}`,
		`{"name":"Lab hosts","query":"  "}`,
		`{"name":"Lab hosts","query":"name-","actorId":"other"}`,
	} {
		if r := policyRequest(router, cookie, "POST", path, invalid); r.Code != 400 {
			t.Fatalf("accepted invalid saved search: %d %s", r.Code, r.Body)
		}
	}
	r := policyRequest(router, cookie, "POST", path, body)
	var saved inventory.SavedSearch
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &saved) != nil || saved.ID == "" ||
		saved.Query != "name-" || r.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(r.Body.String(), `"actorId"`) || strings.Contains(r.Body.String(), `"items"`) {
		t.Fatalf("create saved search: %d %s", r.Code, r.Body)
	}
	if r := policyRequest(router, cookie, "POST", path, strings.Replace(body, "Lab hosts", "lab hosts", 1)); r.Code != 409 {
		t.Fatalf("duplicate search name: %d %s", r.Code, r.Body)
	}
	other := inventory.SavedSearch{ID: "other-search", ActorID: "other", SavedSearchInput: inventory.SavedSearchInput{Name: "Lab hosts", Query: "other-query"}}
	if err := database.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	r = policyRequest(router, cookie, "GET", path, "")
	var searches []inventory.SavedSearch
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &searches) != nil || len(searches) != 1 || searches[0].ID != saved.ID {
		t.Fatalf("list personal searches: %d %s", r.Code, r.Body)
	}
	if r := policyRequest(router, cookie, "DELETE", path+"/"+other.ID, ""); r.Code != 404 {
		t.Fatalf("foreign search deletable: %d %s", r.Code, r.Body)
	}
	assertHost := func(id string) {
		t.Helper()
		r := policyRequest(router, cookie, "GET", "/api/inventory/search?q="+saved.Query, "")
		var page inventory.SearchPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || len(page.Hosts) != 1 || page.Hosts[0].ID != id {
			t.Fatalf("expected only host %q from current scope: %d %s", id, r.Code, r.Body)
		}
	}
	assertHost("dev")
	if err := database.Exec("UPDATE role_grants SET scope_id='prod' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	assertHost("prod")
	if r := policyRequest(router, cookie, "DELETE", path+"/"+saved.ID, ""); r.Code != 204 {
		t.Fatalf("remove personal search: %d %s", r.Code, r.Body)
	}
	if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 200 || strings.TrimSpace(r.Body.String()) != "[]" {
		t.Fatalf("removed search remains visible: %d %s", r.Code, r.Body)
	}
}
