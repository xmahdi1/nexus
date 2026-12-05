package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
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

var sshFixturePath = flag.String("runtime-ssh-fixture", "", "Private payload for a disposable SSH target created by tools_image_lab.py")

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

func TestManagedRuntimeReachesVerifiedSSH(t *testing.T) {
	if *sshFixturePath == "" {
		t.Skip("requires the disposable SSH target from tools_image_lab.py")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run the SSH fixture as an unprivileged user on a disposable runner")
	}
	data, err := os.ReadFile(*sshFixturePath)
	if err != nil {
		t.Fatal("could not load the disposable SSH fixture")
	}
	defer clear(data)
	var fixture struct {
		Container string                     `json:"container"`
		HostKey   string                     `json:"hostKey"`
		Input     map[string]json.RawMessage `json:"input"`
	}
	var targets []map[string]any
	if json.Unmarshal(data, &fixture) != nil || !digest(fixture.Container) ||
		json.Unmarshal(fixture.Input["targets"], &targets) != nil || len(targets) != 1 ||
		targets[0]["host"] != "target" || !strings.HasPrefix(fixture.HostKey, "target ssh-ed25519 ") {
		t.Fatal("invalid disposable SSH fixture")
	}
	runtime, ctx := runtimeFixture(t)
	enableRuntime(t, runtime, ctx)
	network := "/networks/" + runtime.tools.Network.ID
	if err := runtime.engine.mutate(ctx, http.MethodPost, network+"/connect", map[string]any{
		"Container": fixture.Container, "EndpointConfig": map[string]any{"Aliases": []string{"target"}},
	}, nil, 200); err != nil {
		t.Fatal("could not connect the disposable target to the managed test network", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := runtime.engine.mutate(cleanup, http.MethodPost, network+"/disconnect", map[string]string{
			"Container": fixture.Container,
		}, nil, 200); err != nil {
			t.Error("could not disconnect the disposable SSH target", err)
		}
	})
	listener, path := socket(t)
	server := Server{APIUID: uint32(os.Geteuid()), Backend: runtime, Jobs: runtime, ToolsImage: runtime.cfg.ToolsImage}
	serverContext, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serverContext, listener) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error("managed socket failed", err)
		}
	}()
	client, err := NewClient(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	program, _ := AnsibleProgram(runtime.cfg.ToolsImage)
	for _, accept := range []bool{false, true} {
		id := nonce(t)
		fixture.Input["id"], _ = json.Marshal(id)
		if accept {
			targets[0]["knownHosts"] = fixture.HostKey
		}
		fixture.Input["targets"], _ = json.Marshal(targets)
		input, _ := json.Marshal(fixture.Input)
		hash := jobsupervisor.DigestWithInput(program, input)
		result, err := client.ExecuteAnsible(ctx, jobsupervisor.Request{
			Action: "start", ID: id, Hash: hash, Command: program, Input: input,
			RuntimeSeconds: 60, Isolation: "ansible",
		})
		clear(input)
		if err != nil || !operationID.MatchString(result.InvocationID) {
			t.Fatal("managed SSH invocation was not observed", err)
		}
		request := jobsupervisor.Request{Action: "inspect", ID: id, Hash: hash, InvocationID: result.InvocationID}
		for i := 0; i < 160 && err == nil && !result.Terminal(); i++ {
			time.Sleep(100 * time.Millisecond)
			result, err = client.ExecuteAnsible(ctx, request)
		}
		var report struct {
			Hosts map[string]struct{ Changed, Unreachable int }
		}
		if err != nil || !result.Terminal() || result.ExitCode == nil ||
			json.Unmarshal([]byte(result.Output), &report) != nil {
			t.Fatal("managed SSH result was not verified", err)
		}
		target := report.Hosts["fixture"]
		if accept && (*result.ExitCode != 0 || target.Changed != 1) ||
			!accept && (*result.ExitCode == 0 || target.Unreachable != 1) {
			t.Fatal("managed job did not enforce SSH host identity", target)
		}
		request.Action = "release"
		if released, err := client.ExecuteAnsible(ctx, request); err != nil || !released.Released {
			t.Fatal("managed SSH artifacts were not released", err)
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestManagedRuntimeInspectsWithoutProvisioning(t *testing.T) {
	image := "sha256:" + strings.Repeat("a", 64)
	cfg := Installation{ID: nonce(t), ToolsImage: image}
	network := networkRecord{Invocation: nonce(t), ID: strings.Repeat("b", 64)}
	labels := cfg.labels("ansible-network")
	labels["io.nexus.invocation"] = network.Invocation
	ctx := context.Background()
	runtime := DockerRuntime{
		cfg: cfg, ctx: ctx, mu: make(chan struct{}, 1),
		tools: toolsRecord{Ansible: componentRecord{Requested: true}, Network: network},
	}
	runtime.engine = &engine{api: "1.51", http: &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet {
			t.Fatalf("inspection sent %s %s", request.Method, request.URL.Path)
		}
		var data []byte
		switch request.URL.Path {
		case "/v1.51/images/" + image + "/json":
			data, _ = json.Marshal(map[string]string{"Id": image})
		case "/v1.51/networks/" + network.ID:
			data, _ = json.Marshal(networkState{
				ID: network.ID, Name: "nexus-" + cfg.ID + "-ansible-" + network.Invocation,
				Driver: "bridge", Scope: "local", Labels: labels,
			})
		default:
			t.Fatalf("unexpected inspection path %s", request.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}}
	request := Request{Protocol: Protocol, Tool: "ansible", Action: "inspect"}
	status, err := runtime.Reconcile(ctx, request)
	if err != nil || status.State != "degraded" || status.Reason != "health_check" {
		t.Fatal("an unverified image was reported ready", status, err)
	}
	runtime.tools.AnsibleImageID = image
	status, err = runtime.Reconcile(ctx, request)
	if err != nil || status.State != "ready" {
		t.Fatal("the recorded health result was not reusable", status, err)
	}
	runtime.tools.Network.ID = ""
	status, err = runtime.Reconcile(ctx, request)
	if err != nil || status.State != "degraded" || status.Reason != "operation_uncertain" {
		t.Fatal("an unconfirmed network was reported ready", status, err)
	}
}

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
