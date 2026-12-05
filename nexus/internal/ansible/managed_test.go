package ansible

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/jobsupervisor"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
)

func TestManagedPlanAndRunUseInstallationScopeAndFreezeWorker(t *testing.T) {
	service, owner, approver, remote, oldRevision := fixture(t)
	client, err := toolruntime.NewClient(filepath.Join(t.TempDir(), "runtime.sock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	image := "sha256:" + strings.Repeat("a", 64)
	runtime, err := NewManagedRuntime(service, nil, true, client, image)
	if err != nil {
		t.Fatal(err)
	}
	central, err := runtime.CreateProject(owner, "", "Shared project")
	if err != nil || central.ServerID != "" {
		t.Fatal("central project requires a registered controller", err)
	}
	bundle, err := service.Content(owner, "controller", remote.ID, oldRevision.ID)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := runtime.CreateRevision(owner, "", central.ID, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Content(owner, "controller", central.ID, revision.ID); err == nil {
		t.Fatal("central content was readable through a host scope")
	}
	view, err := runtime.Prepare(owner, "", central.ID, planInput(revision))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Approve(approver, "", view.ID, view.Digest, revision.Digest); !errors.Is(err, ErrDenied) {
		t.Fatal("host-scoped approval was accepted for a shared project", err)
	}
	for _, role := range []string{"ansible-approver", "secret-reader"} {
		if err := service.DB.Create(&authorization.Grant{
			ID: "shared-" + role, PrincipalID: approver.User.ID, PrincipalKind: "user", RoleID: role,
			ScopeType: "global", CreatedBy: owner.User.ID, CreatedAt: time.Now().UTC(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runtime.Approve(approver, "", view.ID, view.Digest, revision.Digest); err != nil {
		t.Fatal(err)
	}
	updated, err := NewManagedRuntime(service, nil, true, client, "sha256:"+strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := updated.AuthorizedPlan(view.ID); !errors.Is(err, ErrConflict) {
		t.Fatal("changed worker image inherited approval", err)
	}

	job := &fixtureJob{Service: jobsupervisor.NewService(service.DB, service.Key, nil)}
	runtime.controller = func(guard func() bool) jobController {
		job.Guard = guard
		return job
	}
	runtime.input = func(_ context.Context, _ Plan, identity string, _ map[string]string) ([]byte, error) {
		var locks []models.ExecutionHostLock
		if err := service.DB.Where("run_id=?", identity).Find(&locks).Error; err != nil ||
			len(locks) != 1 || locks[0].ServerID != "dev" {
			t.Fatal("managed run failed to reserve only its actual target", locks, err)
		}
		return []byte("synthetic private input"), nil
	}
	runID := strings.Repeat("7", 32)
	run, err := runtime.Start(context.Background(), owner, "", view.ID, runID, nil)
	if err != nil || run.ServerID != "" || run.State != "running" || job.dispatches != 1 {
		t.Fatal("managed execution failed to admit exactly one run", run.State, err)
	}
	command, _ := toolruntime.AnsibleProgram(image)
	if run.CommandHash != jobsupervisor.DigestWithInput(command, []byte("synthetic private input")) {
		t.Fatal("managed execution hash did not bind the installed worker")
	}
	if _, err := runtime.Start(context.Background(), owner, "", view.ID, runID, nil); err != nil || job.dispatches != 1 {
		t.Fatal("repeated admission dispatched another run", err)
	}
}
