package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/api/handlers"
	nexusMW "github.com/xmahdi1/nexus/internal/api/middleware"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/models"
)

type proposalWorkflowFixture func(context.Context, string, string, githubactions.WorkflowScope) (githubactions.WorkflowBuild, error)

func (f proposalWorkflowFixture) Verify(ctx context.Context, token, audience string, scope githubactions.WorkflowScope) (githubactions.WorkflowBuild, error) {
	return f(ctx, token, audience, scope)
}

func TestGitHubDeploymentProposals(t *testing.T) {
	database, _, owner, actor := rbacFixture(t, "admin", "global", "")
	cfg := &config.Config{AutomationEnabled: true}
	router := NewRouter(database, cfg, nil, nil)
	grant := authorization.Grant{
		ID: "github-proposal-sponsor", PrincipalID: actor, PrincipalKind: "user", RoleID: "host-control",
		ScopeType: "server", ScopeID: "dev", CreatedAt: time.Now().UTC(),
	}
	if err := database.Create(&grant).Error; err != nil {
		t.Fatal(err)
	}
	for _, app := range []models.DeployedApp{
		{ID: "one", ServerID: "dev", Name: "Offline app", ComposePath: "/opt/one"},
		{ID: "two", ServerID: "dev", Name: "Other app", ComposePath: "/opt/two"},
	} {
		if err := database.Create(&app).Error; err != nil {
			t.Fatal(err)
		}
	}
	check := func(handler http.Handler, cookie *http.Cookie, method, path, body string, status int) string {
		t.Helper()
		response := policyRequest(handler, cookie, method, path, body)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		return response.Body.String()
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	otherDigest := "sha256:" + strings.Repeat("b", 64)
	configure := func(app string, version int, second bool) string {
		t.Helper()
		body := fmt.Sprintf(`{"revision":%d,"service":"web","repository":"ghcr.io/fixture/web","composeRevision":%q,"requireSecondReviewer":%t,"github":{"repository":"fixture/project","repositoryId":"123","workflow":".github/workflows/build.yml","branch":"main"}}`, version, digest, second)
		var policy struct {
			Target string `json:"githubTarget"`
		}
		response := check(router, owner, "PUT", "/api/servers/dev/apps/"+app+"/delivery", body, 200)
		if err := json.Unmarshal([]byte(response), &policy); err != nil || len(policy.Target) != 32 {
			t.Fatal(response, err)
		}
		return policy.Target
	}
	one := configure("one", 0, false)
	two := configure("two", 0, false)
	if one == two {
		t.Fatal("two apps share a submission target")
	}
	const base = "/api/servers/dev/apps/one/delivery"
	const draft = `{"revision":0,"policyRevision":1,"checks":[{"kind":"node","directory":"frontend"},{"kind":"go","directory":"backend"}]}`
	check(router, owner, "PUT", base+"/pipeline", strings.Replace(draft, "frontend", "../frontend", 1), 400)
	check(router, owner, "PUT", base+"/pipeline", draft, 200)
	check(router, owner, "PUT", base+"/pipeline", draft, 409)
	if body := check(router, owner, "GET", base, "", 200); !strings.Contains(body, `"pipeline":{"revision":1,"checks":[{"kind":"node","directory":"frontend"},{"kind":"go","directory":"backend"}]}`) {
		t.Fatal("pipeline order was lost", body)
	}
	if body := check(router, owner, "GET", "/api/servers/dev/apps/two/delivery", "", 200); strings.Contains(body, "frontend") {
		t.Fatal("draft crossed app scope", body)
	}

	verify := proposalWorkflowFixture(func(_ context.Context, token, audience string, scope githubactions.WorkflowScope) (githubactions.WorkflowBuild, error) {
		want := githubactions.WorkflowScope{Repository: "fixture/project", RepositoryID: "123", Workflow: ".github/workflows/build.yml", Branch: "main"}
		if token != "fixture-token:"+audience || scope != want {
			return githubactions.WorkflowBuild{}, githubactions.ErrDenied
		}
		return githubactions.WorkflowBuild{Repository: scope.Repository, RunID: "100", RunAttempt: "1", Commit: strings.Repeat("c", 40)}, nil
	})
	intake := handlers.NewGitHubDeploymentProposalsHandler(handlers.DeploymentProposalsHandler{DB: database, GitHubEnabled: true}, verify)
	receiver := chi.NewRouter()
	receiver.Use(nexusMW.Security(cfg))
	receiver.Use(nexusMW.Management(auth.NewService(database, cfg), authorization.New(database)))
	receiver.Post(authorization.GitHubProposalPath, intake.ServeHTTP)
	token := func(target, image string) string { return "fixture-token:nexus:deploy:" + target + ":" + image }
	submit := func(target, image, bearer string, code int) string {
		t.Helper()
		body := fmt.Sprintf(`{"target":%q,"digest":%q}`, target, image)
		request := secureTestRequest("POST", authorization.GitHubProposalPath, strings.NewReader(body))
		request.Header.Del("Origin")
		request.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, request)
		if response.Code != code || strings.Contains(response.Body.String(), "fixture-token") {
			t.Fatalf("got %d, want %d: %s", response.Code, code, response.Body)
		}
		return response.Body.String()
	}
	check(router, owner, "POST", authorization.GitHubProposalPath, "{}", 401)
	submit(one, digest, "", 401)
	submit(two, digest, token(one, digest), 401)
	submit(one, otherDigest, token(one, digest), 401)
	first := submit(one, digest, token(one, digest), 200)
	if replay := submit(one, digest, token(one, digest), 200); first != replay {
		t.Fatal("duplicate did not return its original proposal", first, replay)
	}
	submit(one, otherDigest, token(one, otherDigest), 409)
	var result struct {
		ID    string `json:"proposalId"`
		State string `json:"state"`
	}
	if err := json.Unmarshal([]byte(first), &result); err != nil || result.ID == "" || result.State != "pending" {
		t.Fatal(first, err)
	}
	content := check(router, owner, "GET", base, "", 200)
	if !strings.Contains(content, `"runId":"100"`) || !strings.Contains(content, strings.Repeat("c", 40)) {
		t.Fatal("missing workflow build", content)
	}
	check(router, owner, "POST", base+"/proposals/"+result.ID+"/approve", "", 200)
	next := configure("one", 1, true)
	submit(one, digest, token(one, digest), 401)
	second := submit(next, digest, token(next, digest), 200)
	if err := json.Unmarshal([]byte(second), &result); err != nil {
		t.Fatal(err)
	}
	check(router, owner, "POST", base+"/proposals/"+result.ID+"/approve", "", 409)
	if err := database.Delete(&grant).Error; err != nil {
		t.Fatal(err)
	}
	submit(next, digest, token(next, digest), 401)
}
