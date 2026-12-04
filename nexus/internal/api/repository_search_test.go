package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/ansible"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func repositorySearchGrant(t *testing.T, database *gorm.DB, actor, role, host string) {
	t.Helper()
	scope := "server"
	if host == "" {
		scope = "global"
	}
	if err := database.Exec("INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at)VALUES(?,?,'user',?,?,?,'fixture',CURRENT_TIMESTAMP)", "search-"+role+"-"+host, actor, role, scope, host).Error; err != nil {
		t.Fatal(err)
	}
}

func TestRepositorySearchKeepsSharedConnectionsOutOfHostScope(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true, AutomationEnabled: true}, nil, nil)
	connection := repositorySearchConnection(t, database, 1, "", "example", "shared-repository")
	project := ansible.Project{ID: strings.Repeat("a", 32), Name: "Shared project", CreatedBy: actor, CreatedAt: time.Now()}
	revision := ansible.Revision{ID: strings.Repeat("b", 32), ProjectID: project.ID, SourceConnectionID: connection.ID, SourceRepositoryID: connection.RepositoryID, SourceCommitSHA: strings.Repeat("c", 40), BundleEnc: "PRIVATE-CONTENT", CreatedBy: actor, CreatedAt: time.Now()}
	if err := database.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&revision).Error; err != nil {
		t.Fatal(err)
	}
	repositorySearchGrant(t, database, actor, "github-actions-reader", "")
	if page := repositorySearchRead(t, router, cookie, "q=shared-repository"); len(page.Repositories) != 0 || page.Scanned != 1 {
		t.Fatal("shared repository affected host-scoped search", page)
	}
	repositorySearchGrant(t, database, actor, "viewer", "")
	repositorySearchGrant(t, database, actor, "ansible-projects", "dev")
	page := repositorySearchRead(t, router, cookie, "q=shared-repository")
	if len(page.Repositories) != 1 || page.Repositories[0].ID != connection.ID ||
		page.Repositories[0].ServerID != "" || len(page.Hosts) != 0 || len(page.Repositories[0].Imports) != 0 {
		t.Fatal("shared metadata was missing or included a host or unauthorized project", page)
	}
	repositorySearchGrant(t, database, actor, "ansible-projects", "")
	page = repositorySearchRead(t, router, cookie, "q=shared-repository")
	if len(page.Repositories) != 1 || len(page.Repositories[0].Imports) != 1 ||
		page.Repositories[0].Imports[0].RevisionID != revision.ID {
		t.Fatal("permitted shared import provenance missing", page)
	}
	if page := repositorySearchRead(t, router, cookie, "q=shared-repository&serverId=dev"); len(page.Repositories) != 0 || page.Scanned != 1 {
		t.Fatal("shared repository leaked into a filtered host window", page)
	}
}

func repositorySearchConnection(t *testing.T, database *gorm.DB, n int, host, owner, name string) githubactions.Connection {
	t.Helper()
	row := githubactions.Connection{ID: fmt.Sprintf("%032x", n), ServerID: host, Owner: owner, Name: name, RepositoryID: int64(1000 + n), ClientID: "PRIVATE-CLIENT-ID", InstallationID: 42, ConfigEnc: "PRIVATE-CONNECTION-CONFIG", CreatedBy: "PRIVATE-ACTOR", CreatedAt: time.Now().UTC()}
	if err := database.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

func repositorySearchRead(t *testing.T, router http.Handler, cookie *http.Cookie, query string) inventory.SearchPage {
	t.Helper()
	r := policyRequest(router, cookie, "GET", "/api/inventory/search?"+query, "")
	var page inventory.SearchPage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(r.Code, r.Body)
	}
	// Query text is intentionally echoed by the existing API; inspect returned
	// data independently when testing searches for protected marker values.
	inspected := page
	inspected.Query = ""
	returned, err := json.Marshal(inspected)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(returned), "PRIVATE-") || strings.Contains(string(returned), "HIDDEN-") {
		t.Fatal("repository metadata escaped its scope", r.Body)
	}
	return page
}

func TestRepositorySearchRequiresIntersectingHostAndModulePermissions(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true, AutomationEnabled: true}, nil, nil)
	hidden := repositorySearchConnection(t, database, 1, "prod", "example", "HIDDEN-repository")
	visible := repositorySearchConnection(t, database, 2, "dev", "example", "calendar-api")
	repositorySearchGrant(t, database, actor, "github-actions-reader", "prod")
	page := repositorySearchRead(t, router, cookie, "q=calendar")
	if len(page.Repositories) != 0 || page.Scanned != 1 || page.Next != "" {
		t.Fatal("permissions from different hosts combined or hidden records counted", page)
	}
	repositorySearchGrant(t, database, actor, "github-actions-reader", "dev")
	page = repositorySearchRead(t, router, cookie, "q=calendar")
	if len(page.Repositories) != 1 || page.Repositories[0].ID != visible.ID || page.Repositories[0].URL != "https://github.com/example/calendar-api" || !slices.Contains(page.Repositories[0].MatchedFields, "repository name") || len(page.Hosts) != 1 || page.Hosts[0].ID != "dev" {
		t.Fatal(page)
	}
	if page.Scanned != 2 {
		t.Fatal("scanned unauthorized repository", page.Scanned)
	}
	for _, query := range []string{"q=PRIVATE-CONNECTION-CONFIG", "q=PRIVATE-CLIENT-ID", "q=PRIVATE-ACTOR"} {
		if p := repositorySearchRead(t, router, cookie, query); len(p.Repositories) != 0 {
			t.Fatal("searched non-allowlisted fields", query)
		}
	}
	if err := database.Model(&githubactions.Connection{}).Where("id=?", visible.ID).Update("disabled", true).Error; err != nil {
		t.Fatal(err)
	}
	page = repositorySearchRead(t, router, cookie, "q=calendar")
	if len(page.Repositories) != 0 || page.Scanned != 1 {
		t.Fatal("disabled repository affects search", page)
	}
	if err := database.Model(&githubactions.Connection{}).Where("id=?", hidden.ID).Update("disabled", true).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("DELETE FROM role_grants WHERE id=?", "search-github-actions-reader-dev").Error; err != nil {
		t.Fatal(err)
	}
	if p := repositorySearchRead(t, router, cookie, "q=calendar"); len(p.Repositories) != 0 {
		t.Fatal("revoked module scope returned a repository")
	}
}

func TestRepositorySearchFiltersBeforePagingAndBindsContinuation(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true, AutomationEnabled: true}, nil, nil)
	repositorySearchGrant(t, database, actor, "github-actions-reader", "dev")
	for i := 1; i <= 104; i++ {
		host, name := "dev", "other"
		if i == 1 {
			host, name = "prod", "HIDDEN-repository"
		}
		if i == 103 || i == 104 {
			name = "needle-repository"
		}
		repositorySearchConnection(t, database, i, host, "example", name)
	}
	page := repositorySearchRead(t, router, cookie, "q=needle&limit=1")
	if len(page.Repositories) != 0 || page.Scanned != 101 || page.Next == "" {
		t.Fatal("unbounded window or hidden row influenced window", page)
	}
	page = repositorySearchRead(t, router, cookie, "q=needle&limit=1&cursor="+page.Next)
	if len(page.Repositories) != 1 || page.Repositories[0].ID != fmt.Sprintf("%032x", 103) || page.Next == "" {
		t.Fatal("filtered after page limit", page)
	}
	cursor := page.Next
	page = repositorySearchRead(t, router, cookie, "q=needle&limit=1&cursor="+cursor)
	if len(page.Repositories) != 1 || page.Repositories[0].ID != fmt.Sprintf("%032x", 104) || page.Next != "" {
		t.Fatal("duplicate or missing continuation", page)
	}
	if r := policyRequest(router, cookie, "GET", "/api/inventory/search?q=other&cursor="+cursor, ""); r.Code != 400 {
		t.Fatal("cursor reused for another query", r.Code)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(decoded, &fields); err != nil {
		t.Fatal(err)
	}
	fields["repo"] = "invalid-cursor"
	bad, _ := json.Marshal(fields)
	if r := policyRequest(router, cookie, "GET", "/api/inventory/search?q=needle&cursor="+base64.RawURLEncoding.EncodeToString(bad), ""); r.Code != 400 {
		t.Fatal("malformed repository cursor accepted", r.Code)
	}
}

func TestRepositorySearchProjectsNeedIndependentPermissionAndExactSourceBinding(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true, AutomationEnabled: true}, nil, nil)
	repositorySearchGrant(t, database, actor, "github-actions-reader", "dev")
	repositorySearchGrant(t, database, actor, "ansible-projects", "prod")
	connection := repositorySearchConnection(t, database, 1, "dev", "example", "calendar-api")
	project := ansible.Project{ID: strings.Repeat("a", 32), ServerID: "dev", Name: "Recorded import <img src=x>", CreatedBy: "PRIVATE-ACTOR", CreatedAt: time.Now()}
	if err := database.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 12; i++ {
		revision := ansible.Revision{ID: fmt.Sprintf("%032x", i), ProjectID: project.ID, ServerID: "dev", SourceConnectionID: connection.ID, SourceRepositoryID: connection.RepositoryID, SourceCommitSHA: strings.Repeat("c", 40), BundleEnc: "PRIVATE-BUNDLE-CONTENTS", CreatedBy: "PRIVATE-ACTOR", CreatedAt: time.Now().Add(time.Duration(i) * time.Second)}
		if err := database.Create(&revision).Error; err != nil {
			t.Fatal(err)
		}
	}
	page := repositorySearchRead(t, router, cookie, "q=calendar")
	if len(page.Repositories) != 1 || len(page.Repositories[0].Imports) != 0 || page.Repositories[0].ImportsLimited {
		t.Fatal("project permissions combined across hosts", page)
	}
	repositorySearchGrant(t, database, actor, "ansible-projects", "dev")
	page = repositorySearchRead(t, router, cookie, "q=calendar")
	row := page.Repositories[0]
	if len(row.Imports) != 10 || !row.ImportsLimited || row.Imports[0].ProjectID != project.ID || row.Imports[0].RevisionID != fmt.Sprintf("%032x", 12) || row.Imports[0].ProjectName != project.Name {
		t.Fatal("bounded import provenance lost", row)
	}
	// Wrong repository identity and cross-host project bindings must be excluded
	// before the import limit, even when their timestamps sort first.
	wrong := ansible.Revision{ID: strings.Repeat("f", 32), ProjectID: project.ID, ServerID: "dev", SourceConnectionID: connection.ID, SourceRepositoryID: 9999, SourceCommitSHA: strings.Repeat("c", 40), BundleEnc: "PRIVATE-BUNDLE-CONTENTS", CreatedAt: time.Now().Add(time.Hour)}
	if err := database.Create(&wrong).Error; err != nil {
		t.Fatal(err)
	}
	foreign := ansible.Project{ID: strings.Repeat("e", 32), ServerID: "prod", Name: "HIDDEN-PROJECT", CreatedBy: actor, CreatedAt: time.Now()}
	if err := database.Create(&foreign).Error; err != nil {
		t.Fatal(err)
	}
	wrong.ID, wrong.ProjectID, wrong.SourceRepositoryID = strings.Repeat("d", 32), foreign.ID, connection.RepositoryID
	if err := database.Create(&wrong).Error; err != nil {
		t.Fatal(err)
	}
	page = repositorySearchRead(t, router, cookie, "q=calendar")
	if len(page.Repositories[0].Imports) != 10 || page.Repositories[0].Imports[0].RevisionID != fmt.Sprintf("%032x", 12) {
		t.Fatal("invalid binding influenced window", page.Repositories)
	}
	if p := repositorySearchRead(t, router, cookie, "q=PRIVATE-BUNDLE-CONTENTS"); len(p.Repositories) != 0 {
		t.Fatal("searched encrypted project content")
	}
	if err := database.Model(&ansible.Project{}).Where("id=?", project.ID).Update("archived", true).Error; err != nil {
		t.Fatal(err)
	}
	if p := repositorySearchRead(t, router, cookie, "q=calendar"); len(p.Repositories[0].Imports) != 0 || p.Repositories[0].ImportsLimited {
		t.Fatal("archived imports disclosed")
	}
	if err := database.Model(&ansible.Project{}).Where("id=?", project.ID).Update("archived", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("DELETE FROM role_grants WHERE id=?", "search-ansible-projects-dev").Error; err != nil {
		t.Fatal(err)
	}
	page = repositorySearchRead(t, router, cookie, "q=calendar")
	if len(page.Repositories[0].Imports) != 0 || page.Repositories[0].ImportsLimited {
		t.Fatal("revoked import context exposed", page)
	}
	repositorySearchGrant(t, database, actor, "ansible-projects", "dev")
	if err := database.Exec("INSERT INTO tool_settings(id,revision,overrides,updated_by,updated_at)VALUES(1,1,?, 'fixture',CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET overrides=excluded.overrides", `{"ansible":false}`).Error; err != nil {
		t.Fatal(err)
	}
	if p := repositorySearchRead(t, router, cookie, "q=calendar"); len(p.Repositories[0].Imports) != 0 || p.Repositories[0].ImportsLimited {
		t.Fatal("disabled Ansible context disclosed")
	}

}

func TestRepositorySearchRespectsToolFlagsAndRejectsUnsafeMetadata(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	repositorySearchGrant(t, database, actor, "github-actions-reader", "dev")
	connection := repositorySearchConnection(t, database, 1, "dev", "example", "calendar-api")
	defaultDisabled := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	if p := repositorySearchRead(t, defaultDisabled, cookie, "q=calendar"); len(p.Repositories) != 0 || p.Scanned != 1 {
		t.Fatal("GitHub implicitly enabled", p)
	}
	setTools := func(overrides string) {
		t.Helper()
		if err := database.Exec("INSERT INTO tool_settings(id,revision,overrides,updated_by,updated_at)VALUES(1,1,?,'fixture',CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET overrides=excluded.overrides,revision=tool_settings.revision+1", overrides).Error; err != nil {
			t.Fatal(err)
		}
	}
	setTools(`{"github":true}`)
	if p := repositorySearchRead(t, defaultDisabled, cookie, "q=calendar"); len(p.Repositories) != 1 {
		t.Fatal("persistent tool choice ignored", p)
	}
	setTools(`{"github":false}`)
	enabled := NewRouter(database, &config.Config{InventoryEnabled: true, AutomationEnabled: true}, nil, nil)
	if p := repositorySearchRead(t, enabled, cookie, "q=calendar"); len(p.Repositories) != 0 {
		t.Fatal("disabled module searched", p)
	}
	setTools(`{"github":true}`)
	for _, owner := range []string{"evil@example", "javascript:alert(1)", "example/../PRIVATE-token"} {
		if err := database.Model(&githubactions.Connection{}).Where("id=?", connection.ID).Update("owner", owner).Error; err != nil {
			t.Fatal(err)
		}
		if p := repositorySearchRead(t, enabled, cookie, "q=calendar"); len(p.Repositories) != 0 {
			t.Fatal("unsafe repository metadata returned", p)
		}
	}
}
