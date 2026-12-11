package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestDeploymentProposals(t *testing.T) {
	database, router, owner, actor := rbacFixture(t, "admin", "global", "")
	check := func(cookie *http.Cookie, method, path, body string, status int) string {
		t.Helper()
		response := policyRequest(router, cookie, method, path, body)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		if strings.Contains(response.Body.String(), "PRIVATE-FIXTURE") {
			t.Fatal("response contains private app data")
		}
		return response.Body.String()
	}
	for _, app := range []models.DeployedApp{
		{ID: "one", ServerID: "dev", Name: "Offline app", ComposePath: "/opt/nexus-apps/PRIVATE-FIXTURE", VarsEnc: "PRIVATE-FIXTURE"},
		{ID: "two", ServerID: "prod", Name: "Other app", ComposePath: "/opt/PRIVATE-FIXTURE-2"},
	} {
		if err := database.Create(&app).Error; err != nil {
			t.Fatal(err)
		}
	}
	execute := authorization.Grant{
		ID: "proposal-submit", PrincipalID: actor, PrincipalKind: "user", RoleID: "host-control",
		ScopeType: "server", ScopeID: "dev", CreatedAt: time.Now().UTC(),
	}
	if err := database.Create(&execute).Error; err != nil {
		t.Fatal(err)
	}
	invite := check(owner, "POST", "/api/users/invitations", `{"username":"reviewer","roleId":"admin","scopeType":"server","scopeId":"dev","currentPassword":"RBAC fixture password"}`, 201)
	var issued auth.InviteResult
	if err := json.Unmarshal([]byte(invite), &issued); err != nil {
		t.Fatal(err)
	}
	check(&http.Cookie{}, "POST", "/api/auth/invitations/accept", fmt.Sprintf(`{"token":%q,"password":"Reviewer fixture password"}`, issued.Token), 200)
	login := policyRequest(router, &http.Cookie{}, "POST", "/api/auth/login", `{"username":"reviewer","password":"Reviewer fixture password"}`)
	if login.Code != 200 || len(login.Result().Cookies()) == 0 {
		t.Fatal(login.Code, login.Body)
	}
	reviewer := login.Result().Cookies()[0]
	const base = "/api/servers/dev/apps/one/delivery"
	const repo = "ghcr.io/fixture/web"
	revision := "sha256:" + strings.Repeat("a", 64)
	image := repo + "@sha256:" + strings.Repeat("b", 64)
	settings := func(version int, second bool, digest string) string {
		return fmt.Sprintf(`{"revision":%d,"service":"web","repository":%q,"composeRevision":%q,"requireSecondReviewer":%t}`, version, repo, digest, second)
	}
	id := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	input := func(n, version int, image string) string {
		return fmt.Sprintf(`{"requestId":%q,"image":%q,"policyRevision":%d}`, id(n), image, version)
	}
	approve := func(n int) string { return base + "/proposals/" + id(n) + "/approve" }
	check(reviewer, "GET", "/api/servers/prod/apps/registered", "", 404)
	check(reviewer, "GET", "/api/servers/dev/apps/two/delivery", "", 404)
	check(reviewer, "PUT", base, settings(0, false, revision), 403)
	check(reviewer, "POST", base+"/preflight", "", 403)
	check(owner, "POST", "/api/servers/dev/apps/two/delivery/preflight", "", 404)
	check(owner, "POST", base+"/preflight", "", 409)
	if body := check(reviewer, "GET", "/api/servers/dev/apps/registered", "", 200); !strings.Contains(body, "Offline app") || strings.Contains(body, "Other app") {
		t.Fatal(body)
	}
	check(owner, "PUT", base, settings(0, false, revision), 200)
	check(owner, "PUT", base, settings(0, false, revision), 409)
	check(owner, "POST", base+"/proposals", input(1, 1, repo+":latest"), 400)
	check(owner, "POST", base+"/proposals", input(1, 1, strings.Replace(image, "fixture/web", "other/web", 1)), 400)
	check(owner, "POST", base+"/proposals", input(1, 1, image), 200)
	check(owner, "POST", base+"/proposals", input(1, 1, image), 200)
	check(owner, "POST", base+"/proposals", input(1, 1, image[:len(image)-1]+"c"), 409)
	if body := check(owner, "POST", approve(1), "", 200); !strings.Contains(body, `"state":"approved"`) {
		t.Fatal(body)
	}
	deploy := base + "/proposals/" + id(1) + "/deploy"
	check(owner, "POST", deploy, "", 409)
	check(reviewer, "POST", deploy, "", 403)
	if err := database.Model(&models.Server{}).Where("id='dev'").Updates(map[string]any{
		"username": "root", "private_key_enc": "fixture", "known_host_key": "SHA256:" + strings.Repeat("a", 43),
	}).Error; err != nil {
		t.Fatal(err)
	}
	supervised := NewRouter(database, &config.Config{OperationSupervisionEnabled: true}, nil, nil)
	for i := 0; i < 2; i++ {
		response := policyRequest(supervised, owner, "POST", deploy, "")
		if response.Code != 202 || !strings.Contains(response.Body.String(), `"state":"not_started"`) || strings.Contains(response.Body.String(), "PRIVATE-FIXTURE") {
			t.Fatal(response.Code, response.Body.String())
		}
	}
	if body := check(owner, "GET", base, "", 200); !strings.Contains(body, `"rollout":`) {
		t.Fatal("proposal did not retain the run", body)
	}
	check(owner, "PUT", base, settings(1, true, revision), 200)
	if body := check(owner, "PUT", base, strings.Replace(settings(2, true, revision), `,"requireSecondReviewer":true`, "", 1), 200); !strings.Contains(body, `"requireSecondReviewer":true`) {
		t.Fatal("omitting the approval setting weakened the policy", body)
	}
	if body := check(owner, "GET", base, "", 200); !strings.Contains(body, `"state":"invalidated"`) {
		t.Fatal(body)
	}
	check(owner, "POST", approve(1), "", 409)
	check(owner, "POST", base+"/proposals", input(2, 2, image), 200)
	check(owner, "POST", approve(2), "", 409)
	check(reviewer, "POST", approve(2), "", 200)
	check(owner, "POST", base+"/proposals", input(3, 2, image), 200)
	if err := database.Exec("UPDATE deployment_proposals SET expires_at=? WHERE id=?", time.Now().Add(-time.Hour), id(3)).Error; err != nil {
		t.Fatal(err)
	}
	check(reviewer, "POST", approve(3), "", 409)
	check(owner, "POST", base+"/proposals", input(4, 2, image), 200)
	if err := database.Exec("UPDATE deployed_apps SET compose_path=? WHERE id='one'", "/opt/updated").Error; err != nil {
		t.Fatal(err)
	}
	check(reviewer, "POST", approve(4), "", 409)
	check(owner, "POST", base+"/proposals", input(5, 2, image), 409)
	check(owner, "PUT", base, settings(2, true, revision), 200)
	check(owner, "POST", base+"/proposals", input(5, 3, image), 200)
	if err := database.Delete(&execute).Error; err != nil {
		t.Fatal(err)
	}
	check(reviewer, "POST", approve(5), "", 409)
	if err := database.Create(&execute).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Where("principal_id=?", issued.Invitation.UserID).Delete(&authorization.Grant{}).Error; err != nil {
		t.Fatal(err)
	}
	check(reviewer, "POST", approve(5), "", 404)
	check(owner, "POST", approve(5), "", 409)
	check(owner, "PUT", base, settings(3, false, revision), 200)
	check(owner, "POST", approve(5), "", 409)
	check(owner, "POST", base+"/proposals", input(6, 4, image), 200)
	check(owner, "POST", approve(6), "", 200)
	if err := database.Delete(&execute).Error; err != nil {
		t.Fatal(err)
	}
	check(owner, "POST", base+"/proposals", input(7, 4, image), 403)
}
