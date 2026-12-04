package vaultconnect

import (
	"context"
	"encoding/json"

	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/vault"
	"golang.org/x/crypto/ssh"
)

func (s *Service) composeApp(ctx context.Context, serverID, appID string) (models.DeployedApp, error) {
	var app models.DeployedApp
	if vault.WorkloadSocket(appID) == "" || s.db.WithContext(ctx).
		Select("id", "server_id", "name", "compose_path").First(&app, "id=? AND server_id=?", appID, serverID).
		Error != nil || app.ComposePath != "/opt/nexus-apps/"+app.Name {
		return models.DeployedApp{}, ErrInput
	}
	return app, nil
}

func (s *Service) ComposeTargets(ctx context.Context, serverID, appID string, allowed func() bool) ([]vault.ComposeTarget, error) {
	if allowed == nil || !allowed() || !s.enabled() {
		return nil, ErrUnavailable
	}
	app, err := s.composeApp(ctx, serverID, appID)
	if err != nil {
		return nil, err
	}
	var host models.Server
	if s.db.WithContext(ctx).First(&host, "id=?", serverID).Error != nil || host.KnownHostKey == "" {
		return nil, ErrInput
	}
	client, err := s.connect(ctx, models.ManagedVaultConnection{ServerID: serverID, HostKey: host.KnownHostKey})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	if !allowed() {
		return nil, ErrUnavailable
	}
	targets, err := vault.InspectComposeWorkloads(ctx, client, app.Name)
	if !allowed() {
		return nil, ErrUnavailable
	}
	return targets, err
}

func (s *Service) AttachCompose(ctx context.Context, serverID, appID, path string, target vault.ComposeTarget, allowed func() bool) (models.ManagedVaultConnection, error) {
	if allowed == nil || !allowed() || !s.enabled() {
		return models.ManagedVaultConnection{}, ErrUnavailable
	}
	if _, err := s.composeApp(ctx, serverID, appID); err != nil {
		return models.ManagedVaultConnection{}, err
	}
	binding, err := json.Marshal(target)
	if err != nil {
		return models.ManagedVaultConnection{}, ErrInput
	}
	return s.attach(ctx, models.ManagedVaultConnection{
		ServerID: serverID, WorkloadKind: "compose", Workload: appID + "/" + target.Service,
		Path: path, ComposeAppID: appID, ComposeTarget: string(binding),
	}, allowed)
}

type boundWorkload struct {
	native  vault.NativeWorkload
	compose *vault.ComposeWorkload
}

func (s *Service) validWorkload(ctx context.Context, row models.ManagedVaultConnection) bool {
	_, err := s.workload(ctx, row)
	return err == nil
}

func (s *Service) workload(ctx context.Context, row models.ManagedVaultConnection) (boundWorkload, error) {
	if row.WorkloadKind == "systemd" {
		workload := nativeWorkload(row)
		if !workload.Valid() {
			return boundWorkload{}, ErrInput
		}
		return boundWorkload{native: workload}, nil
	}
	if row.WorkloadKind != "compose" {
		return boundWorkload{}, ErrInput
	}
	app, err := s.composeApp(ctx, row.ServerID, row.ComposeAppID)
	if err != nil {
		return boundWorkload{}, err
	}
	var selected vault.ComposeTarget
	if json.Unmarshal([]byte(row.ComposeTarget), &selected) != nil || row.Workload != app.ID+"/"+selected.Service {
		return boundWorkload{}, ErrInput
	}
	workload := vault.ComposeWorkload{
		ID: row.ID, Application: app.Name, ComposeTarget: selected, Path: row.Path, Port: row.Port, Revision: row.Revision,
	}
	if !workload.Valid() {
		return boundWorkload{}, ErrInput
	}
	return boundWorkload{compose: &workload}, nil
}

func (workload boundWorkload) prepare(ctx context.Context, client *ssh.Client, identity vault.WorkloadIdentity) error {
	if workload.compose != nil {
		return vault.PrepareComposeWorkload(ctx, client, *workload.compose, identity)
	}
	return vault.PrepareNativeWorkload(ctx, client, workload.native, identity)
}

func (workload boundWorkload) activate(ctx context.Context, client *ssh.Client) error {
	if workload.compose != nil {
		return vault.ActivateComposeWorkload(ctx, client, *workload.compose)
	}
	return vault.ActivateNativeWorkload(ctx, client, workload.native)
}

func (workload boundWorkload) socket(ctx context.Context, client *ssh.Client) error {
	if workload.compose != nil {
		return vault.PrepareComposeWorkloadSocket(ctx, client, *workload.compose)
	}
	return vault.PrepareNativeWorkloadSocket(ctx, client, workload.native)
}

func (workload boundWorkload) remove(ctx context.Context, client *ssh.Client) error {
	if workload.compose != nil {
		return vault.RemoveComposeWorkload(ctx, client, *workload.compose)
	}
	return vault.RemoveNativeWorkload(ctx, client, workload.native)
}
