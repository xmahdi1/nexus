package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xmahdi1/nexus/internal/ansible"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/toolruntime"
)

func TestManagedAnsibleSettingsAndGlobalWorkspace(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "global", "")
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "runtime.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	client, err := toolruntime.NewClient(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var mutations atomic.Int32
	var latest atomic.Uint64
	helper := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request toolruntime.Request
		if r.URL.Path != "/v1/component" || json.NewDecoder(r.Body).Decode(&request) != nil {
			w.WriteHeader(400)
			return
		}
		switch request.Action {
		case "enable":
			mutations.Add(1)
			latest.Store(request.Revision)
			// A lost response after the helper applied the revision.
			w.WriteHeader(503)
			return
		case "inspect":
		default:
			t.Error("unexpected runtime action", request.Action)
			w.WriteHeader(400)
			return
		}
		status := toolruntime.Status{State: "disabled"}
		if revision := latest.Load(); revision != 0 {
			status = toolruntime.Status{Revision: revision, Requested: true, State: "ready", Version: "2.22.0"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "operationId": request.OperationID, "status": status})
	})}
	go helper.Serve(listener)
	t.Cleanup(func() { _ = helper.Shutdown(context.Background()) })
	cfg := &config.Config{}
	runtime, err := ansible.NewManagedRuntime(&ansible.Service{
		DB: database, Sessions: auth.NewService(database, cfg),
	}, nil, false, client, "sha256:"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouterWithManagedAnsible(database, cfg, nil, nil, runtime, client)
	var state struct {
		features.State
		Managed map[string]toolruntime.Status
	}
	req := func(method, path, body string, status int) *strings.Reader {
		t.Helper()
		result := policyRequest(router, cookie, method, path, body)
		if result.Code != status {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, result.Code, status, result.Body)
		}
		return strings.NewReader(result.Body.String())
	}
	read := func(body *strings.Reader) toolruntime.Status {
		t.Helper()
		if err := json.NewDecoder(body).Decode(&state); err != nil {
			t.Fatal(err)
		}
		return state.Managed[features.Ansible]
	}
	read(req("GET", "/api/settings/tools", "", 200))
	if got := read(req("PUT", "/api/settings/tools/ansible", fmt.Sprintf(`{"revision":%d,"enabled":true}`, state.Revision), 200)); got.Reason != "operation_uncertain" || !state.Tools[features.Ansible] {
		t.Fatal("wanted setting and uncertain helper acknowledgement were not separated", got)
	}
	if got := read(req("GET", "/api/settings/tools", "", 200)); got.State != "ready" || !got.Requested || mutations.Load() != 1 {
		t.Fatal("refresh replayed activation or missed the applied revision", got, mutations.Load())
	}
	for _, scope := range []string{"server", "global"} {
		server := ""
		if scope == "server" {
			server = "dev"
		}
		if err := database.Create(&authorization.Grant{
			ID: "managed-projects-" + scope, PrincipalID: actor, PrincipalKind: "user", RoleID: "ansible-projects",
			ScopeType: scope, ScopeID: server, CreatedBy: actor,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if scope == "server" {
			req("GET", "/api/automation/ansible/projects", "", 403)
		}
	}
	req("POST", "/api/automation/ansible/projects", `{"name":"Shared playbooks"}`, 201)
	req("GET", "/api/servers/dev/ansible/projects", "", 404)
}
