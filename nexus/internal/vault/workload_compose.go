package vault

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

var composeAppName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
var composeProjectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var composeServiceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// ComposeTarget is the reviewed running service of a saved Nexus deployment.
// The fingerprint also binds the files Compose will use for a service change.
type ComposeTarget struct {
	Service     string `json:"service"`
	Project     string `json:"project"`
	Fingerprint string `json:"fingerprint"`
}

func InspectComposeWorkloads(ctx context.Context, client *ssh.Client, application string) ([]ComposeTarget, error) {
	if !composeAppName.MatchString(application) {
		return nil, errors.New("invalid saved Compose app")
	}
	var result []ComposeTarget
	if err := runWorkloadSetup(ctx, client, composeRequest{
		Layout: "compose", Action: "inspect", ComposeWorkload: ComposeWorkload{Application: application},
	}, &result); err != nil {
		return nil, errors.New("could not inspect running services in the saved Compose app")
	}
	const maxServices = 32
	if len(result) > maxServices {
		return nil, errors.New("the saved Compose app has too many running services")
	}
	for _, target := range result {
		if !composeServiceName.MatchString(target.Service) || !composeProjectName.MatchString(target.Project) ||
			strings.HasPrefix(target.Service, "nexus-vault-") || !workloadFingerprint.MatchString(target.Fingerprint) {
			return nil, errors.New("the saved Compose app returned an invalid service")
		}
	}
	return result, nil
}

var workloadFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

type composeRequest struct {
	ComposeWorkload
	Layout     string `json:"layout"`
	Action     string `json:"action"`
	Binary     []byte `json:"binary,omitempty"`
	Trust      []byte `json:"trust,omitempty"`
	ClientCert []byte `json:"clientCert,omitempty"`
	ClientKey  []byte `json:"clientKey,omitempty"`
}

type ComposeWorkload struct {
	ID          string `json:"id"`
	Application string `json:"application"`
	ComposeTarget
	Path     string `json:"path"`
	Port     int    `json:"port"`
	Revision int    `json:"revision"`
}

func (workload ComposeWorkload) Valid() bool {
	return workloadID.MatchString(workload.ID) && composeAppName.MatchString(workload.Application) &&
		composeProjectName.MatchString(workload.Project) && composeServiceName.MatchString(workload.Service) &&
		!strings.HasPrefix(workload.Service, "nexus-vault-") && workloadFingerprint.MatchString(workload.Fingerprint) &&
		safeKVPath(workload.Path, false) && workload.Port >= 1024 && workload.Port <= 65535 && workload.Revision > 0
}

func PrepareComposeWorkload(ctx context.Context, client *ssh.Client, workload ComposeWorkload, identity WorkloadIdentity) error {
	return prepareComposeWorkload(ctx, client, workload, identity, "/opt/nexus/vault-bridge/")
}

func prepareComposeWorkload(ctx context.Context, client *ssh.Client, workload ComposeWorkload, identity WorkloadIdentity, bridgeDirectory string) error {
	if !workload.Valid() {
		return errors.New("invalid Compose Vault workload")
	}
	request := composeRequest{ComposeWorkload: workload, Layout: "compose", Action: "check"}
	var result struct{ Architecture string }
	if err := runWorkloadSetup(ctx, client, request, &result); err != nil {
		return errors.New("the selected Compose service changed or is no longer available")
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
	request.Action, request.Binary = "prepare", bridge
	request.Trust, request.ClientCert, request.ClientKey = identity.Trust, identity.ClientCert, identity.ClientKey
	return runWorkloadSetup(ctx, client, request, new(struct{}))
}

func ActivateComposeWorkload(ctx context.Context, client *ssh.Client, workload ComposeWorkload) error {
	return runComposeWorkload(ctx, client, workload, "activate")
}

func PrepareComposeWorkloadSocket(ctx context.Context, client *ssh.Client, workload ComposeWorkload) error {
	return runComposeWorkload(ctx, client, workload, "socket")
}

func RemoveComposeWorkload(ctx context.Context, client *ssh.Client, workload ComposeWorkload) error {
	return runComposeWorkload(ctx, client, workload, "remove")
}

func runComposeWorkload(ctx context.Context, client *ssh.Client, workload ComposeWorkload, action string) error {
	if !workload.Valid() {
		return errors.New("invalid Compose Vault workload")
	}
	return runWorkloadSetup(ctx, client, composeRequest{ComposeWorkload: workload, Layout: "compose", Action: action}, new(struct{}))
}
