package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var probeDocker = flag.Bool("runtime-docker-probe", false, "Read-only local Docker capability probe; no containers, volumes or networks are created")

func TestInstallationRejectsMutableImagesAndUntrustedFields(t *testing.T) {
	cfg := Installation{Format: 1, ID: strings.Repeat("a", 32), APIUID: 1000, APIGID: 1000, ToolsImage: "ghcr.io/example/tools@sha256:" + strings.Repeat("b", 64), VaultImage: "sha256:" + strings.Repeat("c", 64)}
	data, _ := json.Marshal(cfg)
	got, err := ReadInstallation(data)
	if err != nil || got != cfg {
		t.Fatalf("valid config rejected: %v", err)
	}
	if !cfg.owns(cfg.labels("vault"), "vault") || cfg.owns(cfg.labels("ansible"), "vault") || cfg.owns(map[string]string{}, "vault") || (Installation{}).owns(map[string]string{}, "") {
		t.Fatal("ownership widened")
	}
	for _, mutate := range []func(*Installation){func(i *Installation) { i.ToolsImage = "tools:latest" }, func(i *Installation) { i.VaultImage = "vault:1.0" }, func(i *Installation) { i.ID = "../other" }, func(i *Installation) { i.APIUID = 0 }, func(i *Installation) { i.APIGID = 0 }, func(i *Installation) { i.Format = 2 }} {
		bad := cfg
		mutate(&bad)
		data, _ := json.Marshal(bad)
		if _, err := ReadInstallation(data); !errors.Is(err, ErrInput) {
			t.Fatalf("bad config accepted: %+v", bad)
		}
	}
	data, _ = json.Marshal(cfg)
	for _, body := range []string{string(data[:len(data)-1]) + `,"path":"/"}`, string(data[:len(data)-1]) + `,"ToolsImage":"sha256:` + strings.Repeat("d", 64) + `"}`, strings.Repeat(" ", 4097)} {
		if _, err := ReadInstallation([]byte(body)); !errors.Is(err, ErrInput) {
			t.Fatal("untrusted config accepted")
		}
	}
}

func TestEngineVersionNegotiation(t *testing.T) {
	for _, v := range []struct{ low, high, want string }{{"1.44", "1.52", "1.52"}, {"1.45", "1.45", "1.45"}, {"1.48", "1.60", "1.52"}, {"1.44", "1.44", ""}, {"1.53", "1.60", ""}, {"1.52", "1.45", ""}, {"2.0", "2.1", ""}, {"1.044", "1.52", ""}, {"1.-1", "1.52", ""}} {
		got, err := dockerAPIVersion(v.low, v.high)
		if got != v.want || (err != nil) != (v.want == "") {
			t.Fatalf("%+v: %s %v", v, got, err)
		}
	}
}

func TestProbeRejectsMissingContainmentAndRootlessUntilValidated(t *testing.T) {
	good := engineInfo{OSType: "linux", CgroupVersion: "2", MemoryLimit: true, SwapLimit: true, PidsLimit: true, SecurityOptions: []string{"name=seccomp,profile=builtin"}}
	for _, mutate := range []func(*engineInfo){nil, func(i *engineInfo) { i.CgroupVersion = "1" }, func(i *engineInfo) { i.MemoryLimit = false }, func(i *engineInfo) { i.SwapLimit = false }, func(i *engineInfo) { i.PidsLimit = false }, func(i *engineInfo) { i.SecurityOptions = nil }, func(i *engineInfo) { i.SecurityOptions = append(i.SecurityOptions, "name=rootless") }, func(i *engineInfo) { i.SecurityOptions = append(i.SecurityOptions, "name=userns") }, func(i *engineInfo) { i.OSType = "unsupported" }} {
		info := good
		if mutate != nil {
			mutate(&info)
		}
		var paths []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			if r.Method != "GET" {
				t.Error("probe mutated Docker")
			}
			switch r.URL.Path {
			case "/version":
				_, _ = w.Write([]byte(`{"ApiVersion":"1.52","MinAPIVersion":"1.44"}`))
			case "/v1.52/info":
				_ = json.NewEncoder(w).Encode(info)
			default:
				t.Error("unexpected endpoint", r.URL.Path)
			}
		}))
		e := engine{http: &http.Client{Transport: rewriteTransport{url: server.URL, base: http.DefaultTransport}}}
		err := e.probe(context.Background())
		server.Close()
		if (err == nil) != (mutate == nil) {
			t.Fatalf("unsupported containment accepted: %+v %v", info, err)
		}
		if len(paths) != 2 {
			t.Fatal(paths)
		}
	}
}

type rewriteTransport struct {
	url  string
	base http.RoundTripper
}

func (r rewriteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.URL.Scheme = "http"
	copy.URL.Host = strings.TrimPrefix(r.url, "http://")
	return r.base.RoundTrip(copy)
}

func TestLocalDockerReadOnlyProbe(t *testing.T) {
	if !*probeDocker {
		t.Skip("explicit local read-only fixture probe not requested")
	}
	e := newEngine()
	defer e.http.CloseIdleConnections()
	if err := e.probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Log("Docker capabilities verified using API", e.api)
}
