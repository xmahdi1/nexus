package toolruntime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

var errMissing = errors.New("managed Docker object is missing")
var errOwnership = errors.New("managed Docker object ownership changed")

type sandboxRef struct {
	ID, Name, ImageID string
	Labels            map[string]string
}

type sandboxPlan struct {
	ref    sandboxRef
	config map[string]any
}

type sandboxState struct {
	ID    string `json:"Id"`
	Image string
	Name  string
	State struct {
		Status                      string
		Running, Paused, Restarting bool
		Dead                        bool
		Pid, ExitCode               int
		OOMKilled                   bool
		StartedAt, FinishedAt       string
	}
	Config struct{ Labels map[string]string }
}

func (s sandboxState) empty() bool {
	return !s.State.Running && !s.State.Paused && !s.State.Restarting && !s.State.Dead && s.State.Pid == 0 && (s.State.Status == "created" || s.State.Status == "exited")
}

// mutate never retries a request, including on a stale pooled connection.
// Ambiguous transport or response failures require inspection of the reserved
// object; they never grant permission to repeat create/start/stop/remove.
func (e *engine) mutate(ctx context.Context, method, path string, input, output any, success ...int) error {
	if e.api == "" {
		return ErrUnsupported
	}
	var data []byte
	if input != nil {
		var err error
		data, err = json.Marshal(input)
		if err != nil {
			return ErrInput
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://docker/v"+e.api+path, bytes.NewReader(data))
	if err != nil {
		return ErrInput
	}
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/json")
	result, err := e.http.Do(request)
	if err != nil {
		return ErrUncertain
	}
	defer result.Body.Close()
	if result.StatusCode == 404 {
		return errMissing
	}
	if result.StatusCode == 409 {
		return errOwnership
	}
	ok := false
	for _, code := range success {
		ok = ok || code == result.StatusCode
	}
	if !ok {
		return ErrUncertain
	}
	if output != nil {
		data, err = io.ReadAll(io.LimitReader(result.Body, 8193))
		if err != nil || len(data) > 8192 || json.Unmarshal(data, output) != nil {
			return ErrUncertain
		}
	}
	return nil
}

// prepareSandbox resolves one of two built-in programs and its fixed profile.
// Persist the reference before createSandbox. No request supplies Docker config.
func (e *engine) prepareSandbox(ctx context.Context, cfg Installation, kind, identity, invocation, network string) (sandboxPlan, error) {
	var ref sandboxRef
	if !operationID.MatchString(cfg.ID) || !operationID.MatchString(identity) || !operationID.MatchString(invocation) || !imageDigest.MatchString(cfg.ToolsImage) || (kind != "ansible-health" && kind != "ansible-job") || (network != "none" && !digest(network)) {
		return sandboxPlan{}, ErrInput
	}
	imageID, err := e.resolveImage(ctx, cfg.ToolsImage)
	if err != nil {
		return sandboxPlan{}, err
	}
	ref = sandboxRef{ImageID: imageID, Name: "nexus-" + cfg.ID + "-" + kind + "-" + invocation, Labels: cfg.labels(kind)}
	ref.Labels["io.nexus.job"] = identity
	ref.Labels["io.nexus.invocation"] = invocation
	user, program, memory, pids := "10001:10001", "environment_health.py", int64(256<<20), 32
	caps := []string{}
	tmpfs := map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=8m", "/var/lib/nexus-ansible/environment/tmp": "rw,noexec,nosuid,nodev,size=8m,uid=10001,gid=10001,mode=0700"}
	if kind == "ansible-job" {
		user, program, memory, pids = "0:0", "ansible_worker.py", 1<<30, 128
		caps = []string{"CHOWN", "DAC_OVERRIDE", "SETUID", "SETGID"}
		tmpfs = map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=8m", "/run/nexus-ansible-job": "rw,exec,nosuid,nodev,size=512m,nr_inodes=32768,mode=0711"}
	} else if network != "none" {
		return sandboxPlan{}, ErrInput
	}
	host := map[string]any{
		"ReadonlyRootfs": true, "Privileged": false, "CapDrop": []string{"ALL"}, "CapAdd": caps,
		"SecurityOpt": []string{"no-new-privileges"}, "CgroupnsMode": "private", "IpcMode": "private",
		"NetworkMode": network, "Memory": memory, "MemorySwap": memory, "NanoCpus": int64(1_000_000_000), "PidsLimit": pids,
		"Tmpfs": tmpfs, "LogConfig": map[string]any{"Type": "none"}, "RestartPolicy": map[string]any{"Name": "no"},
		"Ulimits": []map[string]any{{"Name": "nofile", "Soft": 256, "Hard": 256}},
	}
	if kind == "ansible-job" && cfg.CollectionsDir != "" {
		host["Mounts"] = []map[string]any{{
			"Type": "bind", "Source": cfg.CollectionsDir, "Target": collectionCachePath, "ReadOnly": true,
		}}
	}
	config := map[string]any{
		"Image": imageID, "User": user, "WorkingDir": "/", "Labels": ref.Labels,
		"Entrypoint": []string{"python3", "-I", "/opt/nexus-tools/" + program},
		"Cmd":        []string{}, "AttachStdout": true, "AttachStderr": true,
		"AttachStdin": kind == "ansible-job", "OpenStdin": kind == "ansible-job", "StdinOnce": true, "Tty": false,
		"Healthcheck": map[string]any{"Test": []string{"NONE"}},
		"HostConfig":  host,
	}
	return sandboxPlan{ref: ref, config: config}, nil
}

func (e *engine) createSandbox(ctx context.Context, plan sandboxPlan) (sandboxRef, error) {
	ref := plan.ref
	var result struct {
		ID string `json:"Id"`
	}
	if err := e.mutate(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(ref.Name), plan.config, &result, 201); err != nil {
		return ref, err
	}
	if !digest(result.ID) {
		return ref, ErrUncertain
	}
	ref.ID = result.ID
	return ref, nil
}

func (e *engine) inspectSandbox(ctx context.Context, ref sandboxRef) (sandboxState, error) {
	var result sandboxState
	kind, installation, invocation := ref.Labels["io.nexus.component"], ref.Labels["io.nexus.installation"], ref.Labels["io.nexus.invocation"]
	if (ref.ID != "" && !digest(ref.ID)) || !imageDigest.MatchString(ref.ImageID) || len(ref.Labels) != 4 || !operationID.MatchString(installation) || !operationID.MatchString(invocation) || !operationID.MatchString(ref.Labels["io.nexus.job"]) || (kind != "ansible-health" && kind != "ansible-job") || ref.Name != "nexus-"+installation+"-"+kind+"-"+invocation {
		return result, ErrInput
	}
	identity := ref.ID
	if identity == "" {
		identity = ref.Name
	}
	if err := e.read(ctx, "/v"+e.api+"/containers/"+identity+"/json", &result); err != nil {
		return result, err
	}
	if !digest(result.ID) || (ref.ID != "" && result.ID != ref.ID) || result.Image != ref.ImageID || result.Name != "/"+ref.Name {
		return sandboxState{}, errOwnership
	}
	for name, value := range ref.Labels {
		if result.Config.Labels[name] != value {
			return sandboxState{}, errOwnership
		}
	}
	return result, nil
}

func (e *engine) startSandbox(ctx context.Context, ref sandboxRef) error {
	if !digest(ref.ID) {
		return ErrInput
	}
	state, err := e.inspectSandbox(ctx, ref)
	if err != nil {
		return err
	}
	if !state.empty() || state.State.Status != "created" {
		return ErrUncertain
	}
	return e.mutate(ctx, http.MethodPost, "/containers/"+ref.ID+"/start", nil, nil, 204)
}

func (e *engine) stopSandbox(ctx context.Context, ref sandboxRef) error {
	if !digest(ref.ID) {
		return ErrInput
	}
	if _, err := e.inspectSandbox(ctx, ref); err != nil {
		return err
	}
	return e.mutate(ctx, http.MethodPost, "/containers/"+ref.ID+"/stop?t=1", nil, nil, 204, 304)
}

func (e *engine) removeSandbox(ctx context.Context, ref sandboxRef) error {
	if !digest(ref.ID) {
		return ErrInput
	}
	state, err := e.inspectSandbox(ctx, ref)
	if err != nil {
		return err
	}
	if !state.empty() {
		return ErrUncertain
	}
	// Never force removal, delete volumes or remove an object by name/label only.
	return e.mutate(ctx, http.MethodDelete, "/containers/"+ref.ID, nil, nil, 204)
}

type attachment struct {
	connection *net.UnixConn
	reader     *bufio.Reader
}

// attachSandbox establishes the stream before start, so an immediate worker
// exit cannot lose its result. Stdin is a raw private stream, not Docker config.
// Wire format: https://docs.docker.com/reference/api/engine/version/v1.51/#tag/Container/operation/ContainerAttach
func (e *engine) attachSandbox(ctx context.Context, ref sandboxRef, stdin bool) (*attachment, error) {
	if !digest(ref.ID) {
		return nil, ErrInput
	}
	if _, err := e.inspectSandbox(ctx, ref); err != nil {
		return nil, err
	}
	connection, err := dockerConnection(ctx)
	if err != nil {
		return nil, err
	}
	fail := func() (*attachment, error) { _ = connection.Close(); return nil, ErrUnavailable }
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	request, _ := http.NewRequest(http.MethodPost, "http://docker/v"+e.api+"/containers/"+ref.ID+"/attach?stream=1&stdout=1&stderr=1&stdin="+strconv.FormatBool(stdin), nil)
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "tcp")
	if request.Write(connection) != nil {
		return fail()
	}
	reader := bufio.NewReader(connection)
	var headers bytes.Buffer
	for headers.Len() <= 8192 {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return fail()
		}
		headers.Write(line)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	if headers.Len() > 8192 {
		return fail()
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(headers.Bytes())), request)
	if err != nil || (response.StatusCode != 101 && response.StatusCode != 200) {
		return fail()
	}
	_ = response.Body.Close()
	return &attachment{connection: connection, reader: reader}, nil
}

func (a *attachment) input(data []byte) error {
	_ = a.connection.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(a.connection, bytes.NewReader(data)); err != nil {
		return ErrUncertain
	}
	if a.connection.CloseWrite() != nil {
		return ErrUncertain
	}
	return nil
}

func (a *attachment) output(deadline time.Time) ([]byte, error) {
	_ = a.connection.SetReadDeadline(deadline)
	var output []byte
	total := 0
	for {
		var header [8]byte
		_, err := io.ReadFull(a.reader, header[:])
		if err == io.EOF {
			return output, nil
		}
		if err != nil || (header[0] != 1 && header[0] != 2) || header[1] != 0 || header[2] != 0 || header[3] != 0 {
			clear(output)
			return nil, ErrUncertain
		}
		length := binary.BigEndian.Uint32(header[4:])
		if length > 65536 || total+int(length) > 100*1024 {
			clear(output)
			return nil, ErrUncertain
		}
		total += int(length)
		chunk := make([]byte, int(length))
		if _, err := io.ReadFull(a.reader, chunk); err != nil {
			clear(chunk)
			clear(output)
			return nil, ErrUncertain
		}
		if header[0] == 1 {
			if len(output)+len(chunk) > 65536 {
				clear(chunk)
				clear(output)
				return nil, ErrUncertain
			}
			output = append(output, chunk...)
		}
		clear(chunk)
	}
}
