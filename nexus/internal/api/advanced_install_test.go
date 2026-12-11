package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestAdvancedInstallRequiresCurrentRedactedReview(t *testing.T) {
	database, router, owner, actor := rbacFixture(t, "admin", "global", "")
	const preview = "/api/servers/dev/apps/deploy-preview"
	const deploy = "/api/servers/dev/apps/deploy"
	input := map[string]any{
		"templateId": "postgresql", "appName": "example", "service": "postgres", "overrides": "image: postgres:17-alpine\nenvironment: {EXTRA: synthetic-secret}",
		"variables": map[string]string{"DB_PASSWORD": "private-postgres-password"},
	}
	request := func(route string, status int) string {
		t.Helper()
		body, _ := json.Marshal(input)
		response := policyRequest(router, owner, "POST", route, string(body))
		if response.Code != status || strings.Contains(response.Body.String(), "synthetic-secret") || strings.Contains(response.Body.String(), "private-postgres-password") {
			t.Fatalf("unexpected response %d for %s", response.Code, route)
		}
		return response.Body.String()
	}
	request(preview, 403)
	if err := database.Create(&authorization.Grant{ID: "advanced-install", PrincipalID: actor, PrincipalKind: "user", RoleID: "host-control", ScopeType: "server", ScopeID: "dev", CreatedAt: time.Now().UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	var reviewed struct {
		Review   string
		Services []string
	}
	if err := json.Unmarshal([]byte(request(preview, 200)), &reviewed); err != nil || reviewed.Review == "" || len(reviewed.Services) != 1 {
		t.Fatal("preview did not return review metadata", err)
	}
	request(deploy, 409)
	input["review"] = reviewed.Review
	input["appName"] = "different-app"
	request(deploy, 409)
	input["appName"] = "example"
	request(deploy, 502)
	if err := database.Delete(&authorization.Grant{}, "id=?", "advanced-install").Error; err != nil {
		t.Fatal(err)
	}
	request(preview, 403)
	request(deploy, 403)
}
