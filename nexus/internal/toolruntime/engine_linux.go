package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var ErrUnsupported = errors.New("shared tools require rootful Linux Docker without user namespace remapping, with cgroup v2, seccomp and memory, swap and PID limits")

type engine struct {
	http *http.Client
	api  string
}
type engineInfo struct {
	OSType          string   `json:"OSType"`
	CgroupVersion   string   `json:"CgroupVersion"`
	MemoryLimit     bool     `json:"MemoryLimit"`
	SwapLimit       bool     `json:"SwapLimit"`
	PidsLimit       bool     `json:"PidsLimit"`
	SecurityOptions []string `json:"SecurityOptions"`
}

func newEngine() *engine {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dockerConnection(ctx)
		},
		MaxConnsPerHost: 8, MaxIdleConnsPerHost: 2, IdleConnTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
	}
	return &engine{http: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
}

func dockerConnection(ctx context.Context) (*net.UnixConn, error) {
	connection, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", "/var/run/docker.sock")
	if err != nil {
		return nil, ErrUnavailable
	}
	unix := connection.(*net.UnixConn)
	if !peerUID(unix, 0) {
		_ = unix.Close()
		return nil, ErrUnavailable
	}
	return unix, nil
}

func dockerAPIVersion(minimum, maximum string) (string, error) {
	parse := func(value string) (int, error) {
		parts := strings.Split(value, ".")
		if len(parts) != 2 || parts[0] != "1" || len(parts[1]) > 3 {
			return 0, ErrUnsupported
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 0 || strconv.Itoa(n) != parts[1] {
			return 0, ErrUnsupported
		}
		return n, nil
	}
	low, err := parse(minimum)
	if err != nil {
		return "", err
	}
	high, err := parse(maximum)
	if err != nil || high < low || high < 45 || low > 52 {
		return "", ErrUnsupported
	}
	return fmt.Sprintf("1.%d", min(high, 52)), nil
}

// Probe checks the capabilities required by the fixed containment profiles.
// A successful probe is not component health or permission to run a job.
func (e *engine) probe(ctx context.Context) error {
	var version struct {
		Minimum string `json:"MinAPIVersion"`
		Maximum string `json:"ApiVersion"`
	}
	if err := e.read(ctx, "/version", &version); err != nil {
		return err
	}
	api, err := dockerAPIVersion(version.Minimum, version.Maximum)
	if err != nil {
		return err
	}
	var info engineInfo
	if err := e.read(ctx, "/v"+api+"/info", &info); err != nil {
		return err
	}
	seccomp := false
	for _, option := range info.SecurityOptions {
		if strings.HasPrefix(option, "name=rootless") || strings.HasPrefix(option, "name=userns") {
			return ErrUnsupported
		}
		if strings.HasPrefix(option, "name=seccomp") {
			seccomp = true
		}
	}
	if info.OSType != "linux" || info.CgroupVersion != "2" || !info.MemoryLimit || !info.SwapLimit || !info.PidsLimit || !seccomp {
		return ErrUnsupported
	}
	e.api = api
	return nil
}

func (e *engine) resolveImage(ctx context.Context, reference string) (string, error) {
	if !imageDigest.MatchString(reference) {
		return "", ErrInput
	}
	var image struct {
		ID string `json:"Id"`
	}
	if err := e.read(ctx, "/v"+e.api+"/images/"+url.PathEscape(reference)+"/json", &image); err != nil {
		return "", err
	}
	if !strings.HasPrefix(image.ID, "sha256:") || !digest(strings.TrimPrefix(image.ID, "sha256:")) {
		return "", ErrUnavailable
	}
	return image.ID, nil
}

func (e *engine) read(ctx context.Context, path string, target any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return ErrInput
	}
	result, err := e.http.Do(r)
	if err != nil {
		return ErrUnavailable
	}
	defer result.Body.Close()
	if result.StatusCode == 404 {
		return errMissing
	}
	if result.StatusCode != 200 {
		return ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(result.Body, 2*1024*1024+1))
	if err != nil || len(data) > 2*1024*1024 {
		return ErrUnavailable
	}
	if json.Unmarshal(data, target) != nil {
		return ErrUnavailable
	}
	return nil
}
