package api

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/xmahdi1/nexus/internal/auth"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func annotationResource(t *testing.T, database *gorm.DB, id, server string) {
	t.Helper()
	row := inventory.Resource{ID: id, ServerID: server, Kind: "service", NaturalKey: id, DisplayName: "observed-" + id, Source: "systemd", DataState: "fresh", LastVerifiedAt: time.Now()}
	if err := database.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("INSERT INTO inventory_services(resource_id,unit,load,active,sub) VALUES(?,?,'loaded','active','running')", id, "fixture.service").Error; err != nil {
		t.Fatal(err)
	}
}

func TestExplorerAnnotationsKeepPinsPrivateAndLabelsAuthorized(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	id := strings.Repeat("a", 64)
	annotationResource(t, database, id, "dev")
	base := "/api/servers/dev/inventory/resources/" + id
	if r := policyRequest(disabled, cookie, "PUT", base+"/pin", `{"pinned":true}`); r.Code != 404 {
		t.Fatal(r.Code)
	}
	if err := database.Create(&inventory.ExplorerPin{ActorID: "another-user", ResourceID: id, CreatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	read := func(pinned bool) {
		t.Helper()
		r := policyRequest(router, cookie, "GET", base+"/annotations", "")
		var a inventory.ResourceAnnotations
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &a) != nil || a.Pinned != pinned || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(r.Code, r.Body)
		}
	}
	read(false)
	for _, body := range []string{`{}`, `{"pinned":null}`, `{"pinned":true,"actorId":"other"}`, `{"pinned":true} {}`} {
		if r := policyRequest(router, cookie, "PUT", base+"/pin", body); r.Code != 400 {
			t.Fatal(body, r.Code, r.Body)
		}
	}
	if r := policyRequest(router, cookie, "PUT", base+"/annotations", `{"label":"Shared","revision":0}`); r.Code != 403 {
		t.Fatal("viewer changed shared label", r.Code)
	}
	for range 2 {
		if r := policyRequest(router, cookie, "PUT", base+"/pin", `{"pinned":true}`); r.Code != 200 {
			t.Fatal(r.Code, r.Body)
		}
	}
	read(true)
	if r := policyRequest(router, cookie, "PUT", strings.Replace(base, "/dev/", "/prod/", 1)+"/pin", `{"pinned":true}`); r.Code != 404 {
		t.Fatal("foreign resource", r.Code)
	}
	if err := database.Model(&inventory.Resource{}).Where("id=?", id).Update("data_state", "retired").Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", base+"/annotations", ""); r.Code != 404 {
		t.Fatal("retired overlay exposed", r.Code)
	}
	r := policyRequest(router, cookie, "GET", "/api/inventory/explorer?pinnedOnly=true", "")
	var page inventory.ExplorerPage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || len(page.Items) != 0 {
		t.Fatal("retired pin returned", r.Code, r.Body)
	}
	if err := database.Exec("UPDATE role_grants SET scope_id='prod' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", base+"/annotations", ""); r.Code != 404 {
		t.Fatal("revoked pin exposed", r.Code)
	}
	if r := policyRequest(router, cookie, "DELETE", "/api/inventory/explorer/pins", ""); r.Code != 204 {
		t.Fatal(r.Code, r.Body)
	}
	var pins []inventory.ExplorerPin
	if err := database.Find(&pins).Error; err != nil {
		t.Fatal(err)
	}
	if len(pins) != 1 || pins[0].ActorID != "another-user" {
		t.Fatal("clearing affected another user", pins)
	}
}

func TestExplorerSharedLabelsUseRevisionsAndKeepObservedIdentity(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	id := strings.Repeat("b", 64)
	annotationResource(t, database, id, "dev")
	base := "/api/servers/dev/inventory/resources/" + id + "/annotations"
	request := func(body string, code int) inventory.ResourceAnnotations {
		t.Helper()
		r := policyRequest(router, cookie, "PUT", base, body)
		if r.Code != code {
			t.Fatalf("%d want %d: %s", r.Code, code, r.Body)
		}
		var a inventory.ResourceAnnotations
		if code == 200 && json.Unmarshal(r.Body.Bytes(), &a) != nil {
			t.Fatal(r.Body)
		}
		return a
	}
	a := request(`{"label":"<img src=x onerror=alert(1)>","revision":0}`, 200)
	if a.Revision != 1 || a.Label != "<img src=x onerror=alert(1)>" {
		t.Fatal(a)
	}
	request(`{"label":"stale","revision":0}`, 409)
	for _, body := range []string{`{"label":"bad\nlabel","revision":1}`, `{"label":"bad\u202elabel","revision":1}`, `{"label":"x"}`, `{"label":"x","revision":-1}`, `{"label":"x","revision":2147483647}`, `{"label":"x","revision":1,"pinned":true}`} {
		request(body, 400)
	}
	request(fmt.Sprintf(`{"label":%q,"revision":1}`, strings.Repeat("é", 65)), 400)
	a = request(`{"label":"","revision":1}`, 200)
	if a.Revision != 2 {
		t.Fatal("clear discarded revision", a)
	}
	request(`{"label":"stale resurrection","revision":1}`, 409)
	request(`{"label":"Application gateway","revision":2}`, 200)
	var resource inventory.Resource
	if err := database.Take(&resource, "id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	if resource.DisplayName != "observed-"+id || resource.NaturalKey != id || resource.ID != id {
		t.Fatal("label changed discovery identity", resource)
	}
	if err := database.Model(&inventory.Resource{}).Where("id=?", id).Update("data_state", "retired").Error; err != nil {
		t.Fatal(err)
	}
	r := policyRequest(router, cookie, "GET", "/api/inventory/explorer", "")
	if r.Code != 200 || strings.Contains(r.Body.String(), "Application gateway") {
		t.Fatal("retired label exposed", r.Code, r.Body)
	}
	if err := database.Model(&inventory.Resource{}).Where("id=?", id).Updates(map[string]any{"data_state": "fresh", "display_name": "renamed-observation"}).Error; err != nil {
		t.Fatal(err)
	}
	r = policyRequest(router, cookie, "GET", base, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), "Application gateway") {
		t.Fatal("rediscovery lost overlay", r.Code, r.Body)
	}
	if err := database.Exec("UPDATE role_grants SET scope_id='prod' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	request(`{"label":"denied","revision":3}`, 404)
}

func TestExplorerPinnedFilteringPrecedesPaginationAndEnforcesQuota(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	for i := 1; i <= 201; i++ {
		annotationResource(t, database, fmt.Sprintf("%064x", i), "dev")
	}
	for _, i := range []int{199, 200} {
		if err := database.Create(&inventory.ExplorerPin{ActorID: actor, ResourceID: fmt.Sprintf("%064x", i), CreatedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(after string) inventory.ExplorerPage {
		t.Helper()
		r := policyRequest(router, cookie, "GET", "/api/inventory/explorer?pinnedOnly=true&limit=1&after="+after, "")
		var page inventory.ExplorerPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
			t.Fatal(r.Code, r.Body)
		}
		return page
	}
	page := read("")
	if len(page.Items) != 1 || page.Items[0].ID != fmt.Sprintf("%064x", 199) || page.Next != page.Items[0].ID || !page.Items[0].Annotations.Pinned {
		t.Fatal("pins filtered after limiting", page)
	}
	page = read(page.Next)
	if len(page.Items) != 1 || page.Next != "" {
		t.Fatal(page)
	}
	for i := 1; i <= 198; i++ {
		if err := database.Create(&inventory.ExplorerPin{ActorID: actor, ResourceID: fmt.Sprintf("%064x", i), CreatedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/servers/dev/inventory/resources/" + fmt.Sprintf("%064x", 201) + "/pin"
	if r := policyRequest(router, cookie, "PUT", path, `{"pinned":true}`); r.Code != 409 {
		t.Fatal("quota bypassed", r.Code, r.Body)
	}
	path = "/api/servers/dev/inventory/resources/" + fmt.Sprintf("%064x", 200) + "/pin"
	if r := policyRequest(router, cookie, "PUT", path, `{"pinned":true}`); r.Code != 200 {
		t.Fatal("idempotent pin rejected at quota", r.Code, r.Body)
	}
	if r := policyRequest(router, cookie, "GET", "/api/inventory/explorer?pinnedOnly=invalid", ""); r.Code != 400 {
		t.Fatal(r.Code)
	}
}

func TestExplorerRelationshipEvidenceMatchesHostRunAndCollector(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	one, two := strings.Repeat("c", 64), strings.Repeat("d", 64)
	annotationResource(t, database, one, "dev")
	annotationResource(t, database, two, "dev")
	now := time.Now().UTC()
	for _, run := range []inventory.Run{{ID: "visible-run", ServerID: "dev", Status: "partial", StartedAt: now, FinishedAt: &now, Warning: "PRIVATE-WARNING", ActorID: "PRIVATE-ACTOR"}, {ID: "HIDDEN-RUN", ServerID: "prod", Status: "success", StartedAt: now}} {
		if err := database.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Create(&inventory.SourceResult{RunID: "visible-run", ServerID: "dev", Source: "systemd", Status: "ok", CollectedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	for i, entry := range []struct{ run, source string }{{"visible-run", "systemd"}, {"HIDDEN-RUN", "systemd"}, {"visible-run", "invented-collector"}} {
		link := inventory.Relationship{ID: fmt.Sprintf("%064x", i+1), ServerID: "dev", SourceID: one, TargetID: two, Source: entry.source, LastRunID: entry.run, Kind: "manages", DataState: "fresh", LastVerifiedAt: now.Add(-time.Hour)}
		if err := database.Create(&link).Error; err != nil {
			t.Fatal(err)
		}
	}
	r := policyRequest(router, cookie, "GET", "/api/inventory/explorer", "")
	var page inventory.ExplorerPage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || len(page.Relationships) != 3 || strings.Contains(r.Body.String(), "HIDDEN-RUN") {
		t.Fatal(r.Code, r.Body)
	}
	links := page.Relationships
	if links[0].DataState != "stale" || links[0].Evidence.Confidence != "observed" || links[0].Evidence.Run.SourceStatus != "ok" {
		t.Fatal("confidence conflated with freshness", links[0])
	}
	if links[1].LastRunID != "" || links[1].Evidence.Run != nil || links[1].Evidence.Confidence != "unknown" {
		t.Fatal("cross-host provenance", links[1])
	}
	if links[2].Evidence.Confidence != "unknown" || links[2].Evidence.Run.SourceStatus != "" {
		t.Fatal("invented attribution", links[2])
	}
	encoded, _ := json.Marshal(page.Relationships)
	if strings.Contains(string(encoded), "PRIVATE-") {
		t.Fatal("provenance exposed unneeded fields", string(encoded))
	}
}

func TestAnnotationWritesRecheckBoundSession(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	id := strings.Repeat("e", 64)
	annotationResource(t, database, id, "dev")
	sessions := auth.NewService(database, &config.Config{})
	access, err := sessions.Authenticate(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	service := inventory.Service{DB: database, Sessions: sessions}
	if err := database.Exec("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE id=?", access.Session.ID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := service.PinResource(context.Background(), access, "dev", id, true); err == nil {
		t.Fatal("revoked session pinned resource")
	}
	if _, err := service.SaveResourceLabel(context.Background(), access, "dev", id, "Denied", 0); err == nil {
		t.Fatal("revoked session edited label")
	}
	if err := service.ClearExplorerPins(context.Background(), access); err == nil {
		t.Fatal("revoked session cleared pins")
	}
	var count int64
	database.Model(&inventory.ExplorerPin{}).Count(&count)
	if count != 0 {
		t.Fatal("revoked mutation persisted")
	}
}

func TestAnnotationMutationsRejectCrossOriginRequests(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	id := strings.Repeat("f", 64)
	annotationResource(t, database, id, "dev")
	for _, entry := range []struct{ method, path, body string }{
		{"PUT", "/api/servers/dev/inventory/resources/" + id + "/pin", `{"pinned":true}`},
		{"PUT", "/api/servers/dev/inventory/resources/" + id + "/annotations", `{"label":"Denied","revision":0}`},
		{"DELETE", "/api/inventory/explorer/pins", ""},
	} {
		request := secureTestRequest(entry.method, entry.path, strings.NewReader(entry.body))
		request.AddCookie(cookie)
		request.Header.Set("Origin", "https://untrusted.example")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != 403 {
			t.Fatal("cross-origin mutation accepted", entry.path, response.Code)
		}
	}
}
