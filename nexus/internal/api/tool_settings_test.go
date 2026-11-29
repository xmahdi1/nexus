package api

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
)

func TestToolSettingsActivateLiveWithoutGrantingPermissions(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "global", "")
	// All legacy gates start off. Reuse this router throughout to prove that a
	// setting changes live services rather than only their next startup defaults.
	router := NewRouter(database, &config.Config{}, nil, nil)
	read := func() features.State {
		t.Helper()
		r := policyRequest(router, cookie, "GET", "/api/settings/tools", "")
		var state features.State
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &state) != nil {
			t.Fatal("read tool settings", r.Code)
		}
		return state
	}
	set := func(tool string, enabled bool) features.State {
		t.Helper()
		state := read()
		r := policyRequest(router, cookie, "PUT", "/api/settings/tools/"+tool, fmt.Sprintf(`{"revision":%d,"enabled":%t}`, state.Revision, enabled))
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &state) != nil {
			t.Fatal("save tool setting", tool, r.Code, r.Body.String())
		}
		return state
	}
	if read().Tools[features.Ansible] {
		t.Fatal("module enabled before choice")
	}
	state := set(features.Ansible, true)
	if !state.Tools[features.Ansible] || state.Tools[features.GitHub] || !state.Tools[features.Jobs] || !state.Tools[features.Operations] {
		t.Fatal("independent module activation/dependencies", state)
	}
	if r := policyRequest(router, cookie, "GET", "/api/automation/ansible/groups", ""); r.Code != 403 {
		t.Fatal("tool activation granted Ansible permissions", r.Code)
	}
	if err := database.Create(&authorization.Grant{ID: "tool-ansible", PrincipalID: actor, PrincipalKind: "user", RoleID: "ansible-inventory", ScopeType: "server", ScopeID: "dev", CreatedBy: actor}).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", "/api/automation/ansible/groups", ""); r.Code != 200 {
		t.Fatal("Ansible remained disabled after activation", r.Code, r.Body.String())
	}
	set(features.Ansible, false)
	if r := policyRequest(router, cookie, "GET", "/api/automation/ansible/groups", ""); r.Code != 404 {
		t.Fatal("Ansible stayed active after disabling", r.Code)
	}
	if r := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory", ""); r.Code != 404 {
		t.Fatal("inventory enabled implicitly", r.Code)
	}
	set(features.Inventory, true)
	if r := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory", ""); r.Code != 200 {
		t.Fatal("inventory gate did not update", r.Code, r.Body.String())
	}
	set(features.Inventory, false)
	if r := policyRequest(router, cookie, "GET", "/api/servers/dev/inventory", ""); r.Code != 404 {
		t.Fatal("inventory gate stayed open", r.Code)
	}
	state = read()
	if !state.Tools[features.Operations] || !state.Tools[features.Jobs] {
		t.Fatal("disabling a module disabled recovery engines")
	}
	for _, body := range []string{
		`{"revision":1,"enabled":true}`,
		fmt.Sprintf(`{"revision":%d}`, state.Revision),
		fmt.Sprintf(`{"revision":%d,"enabled":"true"}`, state.Revision),
		fmt.Sprintf(`{"revision":%d,"enabled":true,"extra":true}`, state.Revision),
	} {
		r := policyRequest(router, cookie, "PUT", "/api/settings/tools/github", body)
		if r.Code != 400 && r.Code != 409 {
			t.Fatal("invalid/stale write accepted", r.Code)
		}
	}
	for _, key := range []string{features.Jobs, features.Operations, "unknown"} {
		r := policyRequest(router, cookie, "PUT", "/api/settings/tools/"+key, fmt.Sprintf(`{"revision":%d,"enabled":false}`, state.Revision))
		if r.Code != 400 {
			t.Fatal("internal/unrecognized feature writable", key, r.Code)
		}
	}
	if next := read(); next.Revision != state.Revision || next.Tools[features.GitHub] {
		t.Fatal("rejected writes modified state")
	}
	var events int64
	if err := database.Table("authorization_events").Where("action IN ? AND outcome='allowed'", []string{"tools.enable", "tools.disable"}).Count(&events).Error; err != nil || events != 4 {
		t.Fatal("tool changes not audited atomically", events, err)
	}
	var detail int64
	if err := database.Table("authorization_events").Where("action='tools.enable' AND resource_id='ansible'").Count(&detail).Error; err != nil || detail != 1 {
		t.Fatal("audit omitted the changed tool or action", detail, err)
	}
}

func TestToolSettingsDenyUnprivilegedChanges(t *testing.T) {
	for _, role := range []string{"viewer", "admin"} {
		t.Run(role, func(t *testing.T) {
			database, router, cookie, _ := rbacFixture(t, role, "server", "dev")
			for _, method := range []string{"GET", "PUT"} {
				path := "/api/settings/tools"
				if method == "PUT" {
					path += "/ansible"
				}
				if r := policyRequest(router, cookie, method, path, `{"revision":1,"enabled":true}`); r.Code != 403 {
					t.Fatal("server-scoped role accessed global settings", method, r.Code)
				}
			}
			state, err := features.Read(database, features.Values{})
			if err != nil || state.Revision != 1 || state.Tools[features.Ansible] {
				t.Fatal("denied request changed availability", state, err)
			}
		})
	}
}

func TestUnavailableToolSettingsDoNotReopenLegacyOperations(t *testing.T) {
	database, router, cookie, actor := rbacFixture(t, "admin", "global", "")
	if err := database.Create(&authorization.Grant{ID: "tool-host-control", PrincipalID: actor, PrincipalKind: "user", RoleID: "host-control", ScopeType: "server", ScopeID: "dev", CreatedBy: actor}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("UPDATE tool_settings SET overrides='null' WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/servers/dev/containers/fixture/start",
		"/api/servers/dev/compose/up",
		"/api/servers/dev/compose/down",
	} {
		if r := policyRequest(router, cookie, "POST", path, "{}"); r.Code != 503 {
			t.Fatal("legacy operation attempted with unavailable settings", path, r.Code)
		}
	}
}
