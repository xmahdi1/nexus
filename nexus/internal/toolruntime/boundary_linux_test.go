package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type backendFunc func(context.Context, Request) (Status, error)

func (f backendFunc) Reconcile(ctx context.Context, r Request) (Status, error) { return f(ctx, r) }

func TestUntrustedProtocolNeverReachesBackend(t *testing.T) {
	var calls atomic.Int32
	s := Server{Backend: backendFunc(func(context.Context, Request) (Status, error) { calls.Add(1); return Status{}, nil })}
	for _, body := range []string{
		`{"protocol":1,"tool":"vault","action":"inspect","command":"id"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","tool":"ansible"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","Tool":"ansible"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","\u0074ool":"ansible"}`,
		`{"protocol":1,"tool":"vault","action":"inspect"}{}`,
		`{"protocol":2,"tool":"vault","action":"inspect"}`,
		`{"protocol":1,"tool":"docker","action":"inspect"}`,
		`{"protocol":1,"tool":"vault","action":"shell"}`,
		`{"protocol":1,"tool":"vault","action":"enable"}`,
		`{"protocol":1,"tool":"vault","action":"enable","operationId":"../other"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","operationId":"` + strings.Repeat("a", 32) + `"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","url":"http://other"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","mount":"/"}`,
		`{"protocol":1,"tool":"vault","action":"inspect","image":"untrusted:latest"}`,
		`[]`, `null`, strings.Repeat(" ", maxRequest+1),
	} {
		t.Run(body[:min(len(body), 80)], func(t *testing.T) {
			r := httptest.NewRequest("POST", "/v1/component", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.handle(w, r)
			if w.Code != 400 {
				t.Fatalf("got %d for %q", w.Code, body)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid request reached the privileged backend")
	}
}

func TestBoundaryRedactsFailuresAndRejectsFalseReadiness(t *testing.T) {
	for _, status := range []Status{
		{State: "ready", Version: "1.2.3"},
		{State: "ready", Requested: true},
		{State: "ready", Requested: true, Version: "1.2.3", Reason: "sealed"},
		{State: "disabled", Requested: true},
		{State: "preparing"},
		{State: "degraded"},
		{State: "ready", Requested: true, Version: "private material\n"},
	} {
		s := Server{Backend: backendFunc(func(context.Context, Request) (Status, error) { return status, nil })}
		r := httptest.NewRequest("POST", "/v1/component", strings.NewReader(`{"protocol":1,"tool":"vault","action":"inspect"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handle(w, r)
		if w.Code != 503 || strings.Contains(w.Body.String(), "private material") {
			t.Fatalf("invalid status exposed: %s", w.Body.String())
		}
	}
	s := Server{Backend: backendFunc(func(context.Context, Request) (Status, error) {
		return Status{}, errors.New("private credential, internal path")
	})}
	r := httptest.NewRequest("POST", "/v1/component", strings.NewReader(`{"protocol":1,"tool":"vault","action":"inspect"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.handle(w, r)
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") {
		t.Fatal(w.Body.String())
	}
}

func socket(t *testing.T) (*net.UnixListener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, path
}

func TestUnixBoundaryAuthenticatesBothPeers(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("authorized API peer must be unprivileged; native CI runs this as the runner user")
	}
	listener, path := socket(t)
	var calls atomic.Int32
	s := Server{APIUID: uint32(os.Getuid()), Backend: backendFunc(func(_ context.Context, r Request) (Status, error) {
		calls.Add(1)
		if r.Action == "enable" {
			return Status{Requested: true, State: "preparing"}, nil
		}
		return Status{State: "disabled"}, nil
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
	status, err := client.Call(ctx, Request{Protocol: Protocol, Tool: "ansible", Action: "enable", OperationID: strings.Repeat("a", 32), Revision: 1})
	if err != nil || status.State != "preparing" {
		t.Fatalf("enable: %+v %v", status, err)
	}
	status, err = client.Call(ctx, Request{Protocol: Protocol, Tool: "vault", Action: "inspect"})
	if err != nil || status.State != "disabled" || calls.Load() != 2 {
		t.Fatalf("inspect: %+v %v", status, err)
	}
	wrong, err := NewClient(path, uint32(os.Getuid()+1))
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err = wrong.Call(ctx, Request{Protocol: Protocol, Tool: "vault", Action: "inspect"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong helper peer: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatal("wrong helper reached backend")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server failed to stop")
	}
}

func TestUnixBoundaryRejectsClaimedUID(t *testing.T) {
	listener, path := socket(t)
	var calls atomic.Int32
	s := Server{APIUID: uint32(os.Getuid() + 1), Backend: backendFunc(func(context.Context, Request) (Status, error) { calls.Add(1); return Status{State: "disabled"}, nil })}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, listener) }()
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(connection, "POST /v1/component HTTP/1.1\r\nHost: runtime\r\nX-API-UID: "+strconv.Itoa(os.Getuid()+1)+"\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n")
	data, _ := io.ReadAll(connection)
	if len(data) != 0 || calls.Load() != 0 {
		t.Fatal("untrusted Unix peer reached handler")
	}
}

func TestLostMutationResponseIsNotReplayed(t *testing.T) {
	for _, malformed := range []string{"", `{"protocol":2}`, `{"protocol":1,"status":{"state":"disabled"},"status":{"state":"ready"}}`, strings.Repeat("x", maxResponse+1)} {
		listener, path := socket(t)
		var effects atomic.Int32
		srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			effects.Add(1)
			if malformed == "" {
				conn, _, _ := w.(http.Hijacker).Hijack()
				_ = conn.Close()
				return
			}
			_, _ = io.WriteString(w, malformed)
		})}
		go func() { _ = srv.Serve(listener) }()
		t.Cleanup(func() { _ = srv.Close() })
		client, err := NewClient(path, uint32(os.Getuid()))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		_, err = client.Call(context.Background(), Request{Protocol: Protocol, Tool: "vault", Action: "enable", OperationID: strings.Repeat("a", 32), Revision: 1})
		if !errors.Is(err, ErrUncertain) || effects.Load() != 1 {
			t.Fatalf("mutation replayed or uncertainty lost: effects=%d err=%v", effects.Load(), err)
		}
	}
}

func TestOnlyFixedEndpointAndMethodsReachBackend(t *testing.T) {
	var calls atomic.Int32
	s := Server{Backend: backendFunc(func(context.Context, Request) (Status, error) { calls.Add(1); return Status{State: "disabled"}, nil })}
	for _, check := range []struct {
		method, path, contentType string
		code                      int
	}{{"GET", "/v1/component", "application/json", 405}, {"POST", "/containers/create", "application/json", 404}, {"POST", "/v1/component?host=other", "application/json", 404}, {"POST", "/v1/component", "text/plain", 415}} {
		r := httptest.NewRequest(check.method, check.path, strings.NewReader(`{"protocol":1,"tool":"vault","action":"inspect"}`))
		r.Header.Set("Content-Type", check.contentType)
		w := httptest.NewRecorder()
		s.handle(w, r)
		if w.Code != check.code {
			t.Fatal(w.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unexpected backend call")
	}
	good := Status{Requested: true, State: "ready", Version: "2.22.0"}
	data, _ := json.Marshal(response{Protocol: Protocol, Status: &good})
	var result response
	if decode(data, &result) != nil || result.Status == nil || !result.Status.valid() {
		t.Fatal("valid status rejected")
	}
}
