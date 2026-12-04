package vault

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"golang.org/x/crypto/ssh"
)

//go:embed workload_native.py
var nativeWorkloadInstaller string

var nativeUnit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,125}\.service$`)

type NativeWorkload struct {
	ID       string `json:"id"`
	Unit     string `json:"unit"`
	Path     string `json:"path"`
	Port     int    `json:"port"`
	Revision int    `json:"revision"`
}

func (workload NativeWorkload) Valid() bool {
	return WorkloadSocket(workload.ID) != "" && nativeUnit.MatchString(workload.Unit) &&
		!strings.HasPrefix(workload.Unit, "nexus-vault-") &&
		safeKVPath(workload.Path, false) && workload.Port >= 1024 && workload.Port <= 65535 && workload.Revision > 0
}

type nativeWorkloadRequest struct {
	NativeWorkload
	Action     string `json:"action"`
	Binary     []byte `json:"binary,omitempty"`
	Trust      []byte `json:"trust,omitempty"`
	ClientCert []byte `json:"clientCert,omitempty"`
	ClientKey  []byte `json:"clientKey,omitempty"`
}

func PrepareNativeWorkload(ctx context.Context, client *ssh.Client, workload NativeWorkload, identity WorkloadIdentity) error {
	return prepareNativeWorkload(ctx, client, workload, identity, "/opt/nexus/vault-bridge/")
}

func prepareNativeWorkload(ctx context.Context, client *ssh.Client, workload NativeWorkload, identity WorkloadIdentity, bridgeDirectory string) error {
	var result struct{ Architecture string }
	if err := runNativeWorkload(ctx, client, nativeWorkloadRequest{NativeWorkload: workload, Action: "inspect"}, &result); err != nil {
		return errors.New("the target needs Python 3, systemd, administrator access and a dedicated service account")
	}
	var arch string
	switch result.Architecture {
	case "x86_64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	default:
		return errors.New("the target needs AMD64 or ARM64 Linux")
	}
	bridge, err := workloadBridge(bridgeDirectory, arch)
	if err != nil {
		return err
	}
	return runNativeWorkload(ctx, client, nativeWorkloadRequest{
		NativeWorkload: workload, Action: "prepare", Binary: bridge,
		Trust: identity.Trust, ClientCert: identity.ClientCert, ClientKey: identity.ClientKey,
	}, new(struct{}))
}

func workloadBridge(bridgeDirectory, arch string) ([]byte, error) {
	const limit = 16 << 20
	file, err := os.Open(bridgeDirectory + arch)
	if err != nil {
		return nil, errors.New("the installed Nexus image is missing its workload bridge")
	}
	defer file.Close()
	bridge, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(bridge) < 4 || len(bridge) > limit || string(bridge[:4]) != "\x7fELF" {
		return nil, errors.New("the installed workload bridge is invalid")
	}
	return bridge, nil
}

func ActivateNativeWorkload(ctx context.Context, client *ssh.Client, workload NativeWorkload) error {
	return runNativeWorkload(ctx, client, nativeWorkloadRequest{NativeWorkload: workload, Action: "activate"}, new(struct{}))
}

func PrepareNativeWorkloadSocket(ctx context.Context, client *ssh.Client, workload NativeWorkload) error {
	return runNativeWorkload(ctx, client, nativeWorkloadRequest{NativeWorkload: workload, Action: "socket"}, new(struct{}))
}

func RemoveNativeWorkload(ctx context.Context, client *ssh.Client, workload NativeWorkload) error {
	return runNativeWorkload(ctx, client, nativeWorkloadRequest{NativeWorkload: workload, Action: "remove"}, new(struct{}))
}

func runNativeWorkload(ctx context.Context, client *ssh.Client, request nativeWorkloadRequest, result any) error {
	if !request.NativeWorkload.Valid() {
		return errors.New("invalid native Vault workload")
	}
	return runWorkloadSetup(ctx, client, request, result)
}

func runWorkloadSetup(ctx context.Context, client *ssh.Client, request any, result any) error {
	if client == nil {
		return errors.New("a verified SSH connection is required")
	}
	input, err := json.Marshal(request)
	if err != nil {
		return errors.New("invalid native Vault workload request")
	}
	stdin := &workloadInput{data: input, reader: bytes.NewReader(input)}
	defer stdin.erase()
	program := "'" + strings.ReplaceAll(nativeWorkloadInstaller, "'", "'\\''") + "'"
	command := `set -- python3 -I -c ` + program + `
if [ "$(id -u)" = 0 ]; then exec "$@"; fi
exec sudo -n "$@"`
	output, err := nexusssh.Run(ctx, client, command, stdin, 45*time.Second)
	if err != nil {
		return errors.New("the native Vault connector operation is unconfirmed")
	}
	if len(output) > 8192 || json.Unmarshal([]byte(output), result) != nil {
		return errors.New("the native Vault connector could not verify its result")
	}
	return nil
}

type workloadInput struct {
	mu     sync.Mutex
	data   []byte
	reader *bytes.Reader
}

func (input *workloadInput) Read(buffer []byte) (int, error) {
	input.mu.Lock()
	defer input.mu.Unlock()
	return input.reader.Read(buffer)
}

func (input *workloadInput) erase() {
	input.mu.Lock()
	defer input.mu.Unlock()
	input.reader.Reset(nil)
	clear(input.data)
}
