package toolruntime

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"

	"github.com/xmahdi1/nexus/internal/vault"
)

type vaultService struct {
	Invocation    string `json:"invocation"`
	ID            string `json:"id"`
	ImageID       string `json:"imageId"`
	NetworkID     string `json:"networkId"`
	StartRevision uint64 `json:"startRevision"`
	StopRevision  uint64 `json:"stopRevision"`
}

type vaultContainerState struct {
	sandboxState
	HostConfig struct {
		NetworkMode     string
		Privileged      bool
		PublishAllPorts bool
	}
	NetworkSettings struct {
		Networks map[string]struct {
			NetworkID string
			IPAddress string
		}
		Ports map[string][]struct{ HostPort string }
	}
}

func vaultNetworkName(cfg Installation) string {
	return "nexus-" + cfg.ID + "-vault"
}

func (r *DockerRuntime) vaultNetwork(ctx context.Context) (networkState, error) {
	var state networkState
	name := vaultNetworkName(r.cfg)
	if err := r.engine.read(ctx, "/v"+r.engine.api+"/networks/"+name, &state); err != nil {
		return state, err
	}
	if !digest(state.ID) || state.Name != name || state.Driver != "bridge" || state.Scope != "local" ||
		!state.Internal || state.Ingress || !r.cfg.owns(state.Labels, "vault-network") || len(state.Containers) > 3 {
		return networkState{}, errOwnership
	}
	for identity := range state.Containers {
		var member sandboxState
		if !digest(identity) || r.engine.read(ctx, "/v"+r.engine.api+"/containers/"+identity+"/json", &member) != nil ||
			member.ID != identity || (!r.cfg.owns(member.Config.Labels, "vault-service") && !r.cfg.owns(member.Config.Labels, "vault-controller")) {
			return networkState{}, errOwnership
		}
	}
	return state, nil
}

func (r *DockerRuntime) vaultRef(record vaultService) sandboxRef {
	labels := r.cfg.labels("vault-service")
	labels["io.nexus.invocation"] = record.Invocation
	return sandboxRef{
		ID: record.ID, ImageID: record.ImageID, Labels: labels,
		Name: "nexus-" + r.cfg.ID + "-vault-" + record.Invocation,
	}
}

func (r *DockerRuntime) inspectVault(ctx context.Context, record vaultService) (vaultContainerState, error) {
	var state vaultContainerState
	ref := r.vaultRef(record)
	if !operationID.MatchString(record.Invocation) || !imageDigest.MatchString(record.ImageID) ||
		!digest(record.NetworkID) || (record.ID != "" && !digest(record.ID)) {
		return state, ErrUnavailable
	}
	identity := ref.ID
	if identity == "" {
		identity = ref.Name
	}
	if err := r.engine.read(ctx, "/v"+r.engine.api+"/containers/"+identity+"/json", &state); err != nil {
		return state, err
	}
	if !digest(state.ID) || (record.ID != "" && record.ID != state.ID) ||
		state.Name != "/"+ref.Name || state.Image != ref.ImageID || state.HostConfig.NetworkMode != record.NetworkID ||
		state.HostConfig.Privileged || state.HostConfig.PublishAllPorts {
		return vaultContainerState{}, errOwnership
	}
	for label, value := range ref.Labels {
		if state.Config.Labels[label] != value {
			return vaultContainerState{}, errOwnership
		}
	}
	for _, bindings := range state.NetworkSettings.Ports {
		if len(bindings) != 0 {
			return vaultContainerState{}, errOwnership
		}
	}
	return state, nil
}

func (r *DockerRuntime) saveVaultService(record vaultService) error {
	before := r.tools.VaultService
	r.tools.VaultService = record
	if err := r.store.write("tools.json", r.tools); err != nil {
		r.tools.VaultService = before
		return err
	}
	return nil
}

func (r *DockerRuntime) createVault(ctx context.Context, network networkState) error {
	image, err := r.engine.resolveImage(ctx, r.cfg.VaultImage)
	if err != nil {
		return err
	}
	if err := seedVaultIdentity(r.vaultRoot); err != nil {
		return err
	}
	invocation, err := randomIdentity()
	if err != nil {
		return err
	}
	record := vaultService{Invocation: invocation, ImageID: image, NetworkID: network.ID}
	if err := r.saveVaultService(record); err != nil {
		return err
	}
	ref := r.vaultRef(record)
	plan := sandboxPlan{ref: ref, config: map[string]any{
		"Image": image, "User": "100:1000", "Labels": ref.Labels,
		"Entrypoint":  []string{"/usr/bin/dumb-init", "--", "/bin/vault"},
		"Cmd":         []string{"server", "-config=/vault/nexus/vault.hcl"},
		"Healthcheck": map[string]any{"Test": []string{"NONE"}},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{
			network.Name: map[string]any{"Aliases": []string{vaultTLSName}},
		}},
		"HostConfig": map[string]any{
			"ReadonlyRootfs": true, "Privileged": false, "CapDrop": []string{"ALL"},
			"SecurityOpt": []string{"no-new-privileges"}, "CgroupnsMode": "private", "IpcMode": "private",
			"NetworkMode": network.ID, "Memory": 512 << 20, "MemorySwap": 512 << 20, "PidsLimit": 128,
			"NanoCpus": int64(1_000_000_000), "LogConfig": map[string]any{"Type": "none"},
			"RestartPolicy": map[string]any{"Name": "unless-stopped"},
			"Ulimits":       []map[string]any{{"Name": "core", "Soft": 0, "Hard": 0}},
			"Tmpfs": map[string]string{
				"/tmp":        "rw,noexec,nosuid,nodev,size=16m,uid=100,gid=1000,mode=0700",
				"/vault/logs": "rw,noexec,nosuid,nodev,size=16m,uid=100,gid=1000,mode=0700",
			},
			"Mounts": []map[string]any{
				{"Type": "bind", "Source": filepath.Join(r.cfg.VaultDir, "private/identity/server"), "Target": "/vault/nexus", "ReadOnly": true},
				{"Type": "bind", "Source": filepath.Join(r.cfg.VaultDir, "data"), "Target": "/vault/file"},
			},
		},
	}}
	created, err := r.engine.createSandbox(ctx, plan)
	if err != nil {
		return err
	}
	record.ID = created.ID
	return r.saveVaultService(record)
}

func (r *DockerRuntime) reconcileVault(ctx context.Context, action string, status Status) Status {
	degraded := func(reason string) Status {
		status.State, status.Reason = "degraded", reason
		return status
	}
	if r.cfg.VaultDir == "" {
		if status.Requested {
			return degraded("unsupported")
		}
		return status
	}
	record := r.tools.VaultService
	if record.Invocation == "" && !status.Requested {
		return status
	}
	network, err := r.vaultNetwork(ctx)
	if err != nil || (record.NetworkID != "" && record.NetworkID != network.ID) {
		return degraded("ownership_conflict")
	}
	if record.Invocation == "" {
		if action == "inspect" {
			status.State = "preparing"
			return status
		}
		if err := r.createVault(ctx, network); err != nil {
			return degraded("operation_uncertain")
		}
		record = r.tools.VaultService
	}
	state, err := r.inspectVault(ctx, record)
	if errors.Is(err, errOwnership) {
		return degraded("ownership_conflict")
	}
	if err != nil {
		return degraded("operation_uncertain")
	}
	if !status.Requested {
		if state.empty() {
			return status
		}
		if action == "disable" && record.StopRevision < status.Revision {
			record.StopRevision, record.ID = status.Revision, state.ID
			if r.saveVaultService(record) != nil ||
				r.engine.mutate(ctx, http.MethodPost, "/containers/"+state.ID+"/stop?t=3", nil, nil, 204, 304) != nil {
				return degraded("operation_uncertain")
			}
		}
		status.State = "stopping"
		return status
	}
	if state.empty() {
		if action != "enable" || record.StartRevision >= status.Revision {
			return degraded("health_check")
		}
		record.StartRevision, record.ID = status.Revision, state.ID
		if r.saveVaultService(record) != nil ||
			r.engine.mutate(ctx, http.MethodPost, "/containers/"+state.ID+"/start", nil, nil, 204) != nil {
			return degraded("operation_uncertain")
		}
		status.State = "preparing"
		return status
	}
	if !state.State.Running || state.State.Paused || state.State.Restarting || state.State.Pid <= 0 {
		return degraded("health_check")
	}
	client, profile, err := r.vaultClient(network, state)
	if errors.Is(err, errOwnership) {
		return degraded("ownership_conflict")
	}
	if err != nil {
		return degraded("health_check")
	}
	defer client.CloseIdleConnections()
	observed, err := vault.Inspect(ctx, client, profile, "")
	switch {
	case err != nil:
		return degraded("health_check")
	case !observed.Health.Initialized && observed.Health.Status == http.StatusNotImplemented:
		status.State, status.Reason = "preparing", "uninitialized"
	case observed.Health.Sealed:
		return degraded("sealed")
	case observed.Health.Status == http.StatusOK && !observed.Health.Standby && versionText.MatchString(observed.Health.Version):
		if record, err := r.recoveryRecord(); err != nil || !record.Configured {
			status.State, status.Reason = "preparing", "controller_pending"
			return status
		}
		status.State, status.Version = "ready", observed.Health.Version
	default:
		return degraded("health_check")
	}
	return status
}

func (r *DockerRuntime) vaultClient(network networkState, state vaultContainerState) (*http.Client, vault.Profile, error) {
	endpoint, okay := state.NetworkSettings.Networks[network.Name]
	address, err := netip.ParseAddr(endpoint.IPAddress)
	if !okay || len(state.NetworkSettings.Networks) != 1 || endpoint.NetworkID != network.ID ||
		err != nil || !address.Is4() || !address.IsPrivate() {
		return nil, vault.Profile{}, errOwnership
	}
	ca, key, err := vaultControllerIdentity(filepath.Join(r.vaultRoot, "identity"))
	if err != nil {
		return nil, vault.Profile{}, err
	}
	profile := vault.Profile{Port: 8200, TLSName: vaultTLSName, CAPEM: string(ca)}
	client, err := vault.NewManagedClient(profile, func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(address.String(), "8200"))
	}, key)
	return client, profile, err
}
