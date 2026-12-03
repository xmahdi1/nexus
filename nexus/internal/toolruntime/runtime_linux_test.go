package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/jobsupervisor"
)

func runtimeFixture(t *testing.T) (*DockerRuntime, context.Context) {
	t.Helper()
	if *toolsImage == "" {
		t.Skip("requires an explicitly supplied already-local tools image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := Installation{Format: 1, ID: nonce(t), ToolsImage: *toolsImage, VaultImage: "sha256:" + strings.Repeat("d", 64), APIUID: 1000, APIGID: 1000}
	runtime, err := openDockerRuntime(ctx, cfg, path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		if runtime.lock(cleanup) == nil {
			ids, _ := runtime.store.jobs()
			for _, id := range ids {
				receipt, err := runtime.job(id)
				if err != nil {
					continue
				}
				state, err := runtime.engine.inspectSandbox(cleanup, receipt.Container)
				if err == nil {
					receipt.Container.ID = state.ID
					_ = runtime.engine.stopSandbox(cleanup, receipt.Container)
					_ = runtime.engine.removeSandbox(cleanup, receipt.Container)
				}
			}
			if runtime.tools.Network.ID != "" {
				if err := runtime.engine.mutate(cleanup, http.MethodDelete, "/networks/"+runtime.tools.Network.ID, nil, nil, 204); err != nil {
					t.Error("owned network cleanup failed", err)
				}
			}
			runtime.unlock()
		}
		runtime.Close()
	})
	return runtime, ctx
}

func runtimeRequest(t *testing.T, runtime *DockerRuntime) JobRequest {
	t.Helper()
	id, private := nonce(t), "private-fixture-"+nonce(t)
	input, _ := json.Marshal(map[string]any{
		"id": id, "options": map[string]any{"mode": "apply", "tags": []string{}, "skipTags": []string{}, "verbosity": 0, "timeoutSeconds": 30},
		"bundle":    map[string]any{"main": "main.yml", "variables": []string{}, "files": map[string]string{"main.yml": "---\n- hosts: all\n  connection: local\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug:\n        msg: '{{ private_value }}'\n"}},
		"variables": map[string]string{"private_value": private},
		"targets":   []map[string]any{{"serverId": "fixture", "alias": "nexus_host_" + strings.Repeat("a", 64), "host": "192.0.2.1", "user": "fictional", "port": 22, "privateKey": "unused local-test credential", "knownHosts": ""}},
	})
	program, _ := AnsibleProgram(runtime.cfg.ToolsImage)
	return JobRequest{Protocol: Protocol, Action: "start", ID: id, Hash: jobsupervisor.DigestWithInput(program, input), Input: input, RuntimeSeconds: 30}
}

func enableRuntime(t *testing.T, runtime *DockerRuntime, ctx context.Context) {
	t.Helper()
	status, err := runtime.Reconcile(ctx, Request{Protocol: Protocol, Tool: "ansible", Action: "enable", OperationID: nonce(t), Revision: 1})
	if err != nil || status.State != "ready" || status.Version != "2.22.0" || runtime.tools.Network.ID == "" {
		t.Fatal("managed environment did not become ready", status, err)
	}
}

func TestManagedRuntimeExecutesOnceAndPersistsOnlyReceipts(t *testing.T) {
	runtime, ctx := runtimeFixture(t)
	enableRuntime(t, runtime, ctx)
	request := runtimeRequest(t, runtime)
	result, err := runtime.AnsibleJob(ctx, request)
	if err != nil || result.State != "running" || !result.Verified || result.InvocationID == "" {
		t.Fatal("admitted worker was not observed", result, err)
	}
	invocation := result.InvocationID
	duplicate, err := runtime.AnsibleJob(ctx, request)
	if err != nil || duplicate.InvocationID != invocation {
		t.Fatal("a duplicate start changed invocation", duplicate, err)
	}
	inspect := JobRequest{Protocol: Protocol, Action: "inspect", ID: request.ID, Hash: request.Hash, InvocationID: invocation}
	for i := 0; i < 100; i++ {
		result, err = runtime.AnsibleJob(ctx, inspect)
		if err != nil {
			t.Fatal(err)
		}
		if result.Terminal() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !result.Terminal() || result.State != "exited" || !strings.Contains(result.Output, `"playbook_exited"`) {
		t.Fatal("real worker receipt was lost", result, err)
	}
	ids, err := runtime.store.jobs()
	if err != nil || len(ids) != 1 || ids[0] != request.ID {
		t.Fatal("duplicate admission created another transport record", ids, err)
	}
	entries, _ := os.ReadDir(runtime.store.root.Name())
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(runtime.store.root.Name(), entry.Name()))
		if err != nil || strings.Contains(string(data), "private-fixture-") || strings.Contains(string(data), "unused local-test credential") || strings.Contains(string(data), "ansible.builtin.debug") {
			t.Fatal("execution input reached persistent transport storage", err)
		}
	}
	status, err := runtime.Reconcile(ctx, Request{Protocol: Protocol, Tool: "ansible", Action: "disable", OperationID: nonce(t), Revision: 2})
	if err != nil || status.State != "disabled" {
		t.Fatal("completed runtime could not be disabled", status, err)
	}
	if _, err := runtime.Reconcile(ctx, Request{Protocol: Protocol, Tool: "ansible", Action: "enable", OperationID: nonce(t), Revision: 1}); !errors.Is(err, ErrInput) {
		t.Fatal("old settings re-enabled the runtime", err)
	}
	denied, err := runtime.AnsibleJob(ctx, runtimeRequest(t, runtime))
	if err != nil || !denied.NoDispatch || denied.State != "unsupported" {
		t.Fatal("disabled runtime admitted new work", denied, err)
	}
	inspect.Action = "release"
	result, err = runtime.AnsibleJob(ctx, inspect)
	if err != nil || !result.Terminal() || !result.Released {
		t.Fatal("terminal private artifacts could not be released", result, err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestManagedRuntimeRecoversLostCreateWithoutStartingTheJob(t *testing.T) {
	runtime, ctx := runtimeFixture(t)
	enableRuntime(t, runtime, ctx)
	base := runtime.engine.http.Transport
	defer func() { runtime.engine.http.Transport = base }()
	var starts atomic.Int32
	runtime.engine.http.Transport = roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		if strings.HasSuffix(request.URL.Path, "/start") {
			starts.Add(1)
		}
		response, err := base.RoundTrip(request)
		if err == nil && strings.HasSuffix(request.URL.Path, "/containers/create") && response.StatusCode == 201 {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			return nil, errors.New("simulated lost create acknowledgement")
		}
		return response, err
	})
	request := runtimeRequest(t, runtime)
	result, err := runtime.AnsibleJob(ctx, request)
	if !errors.Is(err, ErrUncertain) || result.NoDispatch || result.Terminal() {
		t.Fatal("a lost creation reply invented completion", result, err)
	}
	result, err = runtime.AnsibleJob(ctx, request)
	if err != nil || !result.Terminal() || result.State != "interrupted" || starts.Load() != 0 {
		t.Fatal("recovery replayed a start instead of inspecting the reserved object", result, err, starts.Load())
	}
	request.Action, request.Input, request.RuntimeSeconds, request.InvocationID = "release", nil, 0, result.InvocationID
	result, err = runtime.AnsibleJob(ctx, request)
	if err != nil || !result.Released {
		t.Fatal("unstarted owned object could not be released", result, err)
	}
}
