package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/jobsupervisor"
)

type jobBackendFunc func(context.Context, JobRequest) (jobsupervisor.Snapshot, error)

func (f jobBackendFunc) AnsibleJob(ctx context.Context, r JobRequest) (jobsupervisor.Snapshot, error) {
	return f(ctx, r)
}

func jobFixture() jobsupervisor.Request {
	id := strings.Repeat("a", 32)
	input := []byte(`{"id":"` + id + `","options":{"timeoutSeconds":30},"bundle":{"files":{"main.yml":"private project"}}}`)
	program, _ := AnsibleProgram("sha256:" + strings.Repeat("b", 64))
	return jobsupervisor.Request{Action: "start", ID: id, Hash: jobsupervisor.DigestWithInput(program, input), Command: program, Input: input, RuntimeSeconds: 30, Isolation: "ansible"}
}

func TestManagedJobBoundaryRejectsCommandPathsAndMismatchedInputBeforeBackend(t *testing.T) {
	request := jobFixture()
	valid := JobRequest{Protocol: 1, Action: request.Action, ID: request.ID, Hash: request.Hash, Input: request.Input, RuntimeSeconds: 30}
	data, _ := json.Marshal(valid)
	var calls atomic.Int32
	s := Server{ToolsImage: "sha256:" + strings.Repeat("b", 64), Jobs: jobBackendFunc(func(context.Context, JobRequest) (jobsupervisor.Snapshot, error) {
		calls.Add(1)
		return jobsupervisor.Snapshot{}, nil
	})}
	for _, addition := range []string{`"command":"id"`, `"image":"other:latest"`, `"mount":"/"`, `"network":"host"`, `"worker":"source"`, `"id":"other"`, `"ID":"other"`, `"\u0069d":"other"`} {
		body := string(data[:len(data)-1]) + "," + addition + "}"
		r := httptest.NewRequest("POST", "/v1/ansible/job", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handle(w, r)
		if w.Code != 400 {
			t.Fatal("unsafe job fields accepted", addition, w.Code)
		}
	}
	for _, mutate := range []func(*JobRequest){
		func(r *JobRequest) { r.Input = []byte(`{"id":"other","options":{"timeoutSeconds":30}}`) },
		func(r *JobRequest) { r.RuntimeSeconds = 10 },
		func(r *JobRequest) { r.Hash = strings.Repeat("f", 64) },
		func(r *JobRequest) { r.Input = make([]byte, jobsupervisor.MaxPrivateInput+1) },
		func(r *JobRequest) { r.Action = "inspect" },
		func(r *JobRequest) { r.Action = "execute" },
		func(r *JobRequest) { r.InvocationID = strings.Repeat("c", 32) },
	} {
		bad := valid
		mutate(&bad)
		body, _ := json.Marshal(bad)
		r := httptest.NewRequest("POST", "/v1/ansible/job", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handle(w, r)
		if w.Code != 400 {
			t.Fatal("invalid job input reached admission", w.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached the privileged backend")
	}
}

func TestManagedJobUnixBoundaryAndLostAcknowledgementNeverReplay(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("matching non-root API UID is exercised on the native CI runners")
	}
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "lost acknowledgement"}[lost], func(t *testing.T) {
			listener, path := socket(t)
			var effects atomic.Int32
			s := Server{APIUID: uint32(os.Getuid()), ToolsImage: "sha256:" + strings.Repeat("b", 64), Backend: backendFunc(func(context.Context, Request) (Status, error) { return Status{State: "disabled"}, nil }), Jobs: jobBackendFunc(func(_ context.Context, request JobRequest) (jobsupervisor.Snapshot, error) {
				effects.Add(1)
				if !strings.Contains(string(request.Input), "private project") {
					t.Error("private stdin did not reach the fixed adapter")
				}
				if lost {
					return jobsupervisor.Snapshot{}, errors.New("private credential in backend failure")
				}
				return jobsupervisor.Snapshot{State: "running", Verified: true, InvocationID: strings.Repeat("c", 32)}, nil
			})}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx, listener) }()
			client, err := NewClient(path, uint32(os.Getuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			request := jobFixture()
			request.BeforeDispatch = func() bool { return false }
			result, err := client.ExecuteAnsible(ctx, request)
			if err != nil || !result.NoDispatch || effects.Load() != 0 {
				t.Fatal("revoked dispatch reached the backend", result, err)
			}
			request.BeforeDispatch = func() bool { return true }
			result, err = client.ExecuteAnsible(ctx, request)
			if effects.Load() != 1 || (lost && (!errors.Is(err, ErrUncertain) || result.NoDispatch || result.Terminal())) || (!lost && (err != nil || result.State != "running")) {
				t.Fatal("receipt or uncertain effect misrepresented", effects.Load(), result, err)
			}
			if err != nil && strings.Contains(err.Error(), "credential") {
				t.Fatal("backend failure exposed private data")
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("runtime did not shut down")
			}
		})
	}
}

func TestManagedClientRejectsForeignProgramWithoutSendingIt(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	client := &Client{http: server.Client()}
	request := jobFixture()
	for _, change := range []func(*jobsupervisor.Request){
		func(r *jobsupervisor.Request) { r.Command = "exec arbitrary" },
		func(r *jobsupervisor.Request) { r.Worker = "source" },
		func(r *jobsupervisor.Request) { r.Hash = strings.Repeat("f", 64) },
		func(r *jobsupervisor.Request) { r.Isolation = "backup" },
	} {
		bad := request
		change(&bad)
		if _, err := client.ExecuteAnsible(context.Background(), bad); !errors.Is(err, ErrInput) {
			t.Fatal("invalid fixed program accepted", err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid execution request was sent")
	}
}
