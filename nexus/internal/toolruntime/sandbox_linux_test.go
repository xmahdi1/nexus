package toolruntime

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/jobsupervisor"
)

var toolsImage = flag.String("runtime-tools-image", "", "Run the fixed Docker sandbox/attach tests with this already-local immutable tools image; disposable containers only")

func nonce(t *testing.T) string {
	t.Helper()
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(value)
}

func TestDockerSandboxAndPrivateAttachment(t *testing.T) {
	if *toolsImage == "" {
		t.Skip("requires an explicitly supplied already-local tools image")
	}
	if !imageDigest.MatchString(*toolsImage) {
		t.Fatal("an immutable local image is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	engine := newEngine()
	defer engine.http.CloseIdleConnections()
	if err := engine.probe(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := Installation{Format: 1, ID: nonce(t), ToolsImage: *toolsImage, APIUID: uint32(os.Getuid()), APIGID: uint32(os.Getgid())}
	for _, kind := range []string{"ansible-health", "ansible-job"} {
		t.Run(kind, func(t *testing.T) {
			id, invocation := nonce(t), nonce(t)
			private := "fixture-private-input-" + nonce(t)
			input, _ := json.Marshal(map[string]any{
				"id": id, "options": map[string]any{"mode": "apply", "tags": []string{}, "skipTags": []string{}, "verbosity": 0, "timeoutSeconds": 30},
				"bundle":    map[string]any{"main": "main.yml", "variables": []string{}, "files": map[string]string{"main.yml": "---\n- hosts: all\n  connection: local\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug:\n        msg: '{{ private_value }}'\n"}},
				"variables": map[string]string{"private_value": private},
				"targets":   []map[string]any{{"serverId": "fixture", "alias": "nexus_host_" + strings.Repeat("a", 64), "host": "192.0.2.1", "user": "fictional", "port": 22, "privateKey": "unused local-test credential", "knownHosts": ""}},
			})
			program, _ := AnsibleProgram(cfg.ToolsImage)
			hash := jobsupervisor.DigestWithInput(program, input)
			plan, err := engine.prepareSandbox(ctx, cfg, kind, id, invocation, "none")
			if err != nil {
				t.Fatal(err)
			}
			if plan.ref.Name == "" || plan.ref.ID != "" || plan.ref.ImageID == "" {
				t.Fatal("reservation cannot be persisted before Docker creation")
			}
			ref, err := engine.createSandbox(ctx, plan)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
				defer stop()
				_ = engine.stopSandbox(cleanup, ref)
				if err := engine.removeSandbox(cleanup, ref); err != nil {
					t.Error("owned sandbox cleanup failed", err)
				}
			})
			foreign := ref
			foreign.Labels = make(map[string]string)
			for key, value := range ref.Labels {
				foreign.Labels[key] = value
			}
			foreign.Labels["io.nexus.job"] = nonce(t)
			if _, err := engine.inspectSandbox(ctx, foreign); !errors.Is(err, errOwnership) {
				t.Fatal("another invocation was adopted", err)
			}
			if err := engine.stopSandbox(ctx, foreign); !errors.Is(err, errOwnership) {
				t.Fatal("another invocation was stopped", err)
			}
			if err := engine.removeSandbox(ctx, foreign); !errors.Is(err, errOwnership) {
				t.Fatal("another invocation was removed", err)
			}
			stream, err := engine.attachSandbox(ctx, ref, kind == "ansible-job")
			if err != nil {
				t.Fatal(err)
			}
			defer stream.connection.Close()
			if err := engine.startSandbox(ctx, ref); err != nil {
				t.Fatal(err)
			}
			if err := engine.startSandbox(ctx, ref); !errors.Is(err, ErrUncertain) {
				t.Fatal("an existing start was repeated", err)
			}
			if kind == "ansible-job" {
				if err := stream.input(input); err != nil {
					t.Fatal(err)
				}
			}
			output, err := stream.output(time.Now().Add(40 * time.Second))
			if err != nil || strings.Contains(string(output), private) {
				t.Fatal("private attachment failed or disclosed execution input", err)
			}
			var state sandboxState
			for i := 0; i < 50; i++ {
				state, err = engine.inspectSandbox(ctx, ref)
				if err != nil {
					t.Fatal(err)
				}
				if state.empty() {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !state.empty() || state.State.Status != "exited" || state.State.ExitCode != 0 || state.State.OOMKilled {
				t.Fatal("sandbox did not exit cleanly", state.State)
			}
			var report struct {
				State    string
				Version  string
				ExitCode int
			}
			if json.Unmarshal(output, &report) != nil || report.Version != "2.22.0" || (kind == "ansible-job" && (report.State != "playbook_exited" || report.ExitCode != 0)) || (kind == "ansible-health" && report.State != "ready") {
				t.Fatal("fixed program did not produce its real result")
			}
			var inspection map[string]any
			if err := engine.read(ctx, "/v"+engine.api+"/containers/"+ref.ID+"/json", &inspection); err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(inspection)
			if strings.Contains(string(encoded), private) || strings.Contains(string(encoded), "private_value") || strings.Contains(string(encoded), hash) {
				t.Fatal("private input or digest reached Docker metadata")
			}
			host := inspection["HostConfig"].(map[string]any)
			if host["Privileged"] != false || host["ReadonlyRootfs"] != true || host["NetworkMode"] != "none" || host["PidMode"] != "" || host["CgroupnsMode"] != "private" || host["Memory"].(float64) == 0 || host["PidsLimit"].(float64) == 0 || host["LogConfig"].(map[string]any)["Type"] != "none" || len(inspection["Mounts"].([]any)) != 0 {
				t.Fatal("Docker did not apply the fixed containment profile")
			}
		})
	}
}

func TestAttachmentRejectsTruncationUnknownStreamsAndOversizedFrames(t *testing.T) {
	for _, frame := range []string{"\x01", "\x03\x00\x00\x00\x00\x00\x00\x00", "\x01\x01\x00\x00\x00\x00\x00\x00", "\x01\x00\x00\x00\xff\xff\xff\xff", "\x01\x00\x00\x00\x00\x00\x00\x08short"} {
		listener, path := socket(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			connection, err := listener.AcceptUnix()
			if err == nil {
				_, _ = connection.Write([]byte(frame))
				_ = connection.Close()
			}
		}()
		connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		a := &attachment{connection: connection, reader: bufio.NewReader(connection)}
		if output, err := a.output(time.Now().Add(time.Second)); !errors.Is(err, ErrUncertain) || len(output) != 0 {
			t.Fatal("invalid Docker stream accepted", output, err)
		}
		_ = connection.Close()
		_ = listener.Close()
		<-done
	}
}

func TestAttachmentSeparatesStdoutAndStderr(t *testing.T) {
	listener, path := socket(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		defer connection.Close()
		for i, value := range []string{"result", "private failure"} {
			var header [8]byte
			header[0] = byte(i + 1)
			binary.BigEndian.PutUint32(header[4:], uint32(len(value)))
			_, _ = connection.Write(append(header[:], []byte(value)...))
		}
	}()
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	a := &attachment{connection: connection, reader: bufio.NewReader(connection)}
	output, err := a.output(time.Now().Add(time.Second))
	if err != nil || string(output) != "result" {
		t.Fatal("stderr entered the public receipt", err)
	}
	<-done
}
