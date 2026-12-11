package operations

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/composerelease"
	"github.com/xmahdi1/nexus/internal/jobsupervisor"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/remoteaction"
)

type rolloutController struct {
	*fixtureController
	approved composerelease.Release
}

func (f *rolloutController) DispatchRelease(ctx context.Context, run models.SupervisedRun, release composerelease.Release, input []byte) (jobsupervisor.Snapshot, error) {
	var sent composerelease.Release
	if json.Unmarshal(input, &sent) != nil || sent != f.approved || release != f.approved {
		return jobsupervisor.Snapshot{}, errors.New("release metadata changed")
	}
	return f.Dispatch(ctx, run, composerelease.Command(false))
}

func TestApprovedReleaseUsesOneSupervisedRun(t *testing.T) {
	s, access, calls, _ := operationFixture(t)
	release := composerelease.Release{
		Directory: "/opt/nexus-apps/fixture", Service: "web",
		Revision: "sha256:" + strings.Repeat("a", 64),
		Image:    "ghcr.io/fixture/web@sha256:" + strings.Repeat("b", 64),
	}
	if err := s.DB.Model(&models.Server{}).Where("id='dev'").Updates(map[string]any{
		"username": "root", "private_key_enc": "fixture", "known_host_key": "SHA256:" + strings.Repeat("a", 43),
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&models.DeployedApp{ID: "app", ServerID: "dev", ComposePath: release.Directory}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Exec(`INSERT INTO deployment_policies
		(app_id, compose_path, service, repository, compose_revision, require_second_reviewer, revision)
		VALUES ('app', ?, 'web', 'ghcr.io/fixture/web', ?, 0, 1)`, release.Directory, release.Revision).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.DB.Exec(`INSERT INTO deployment_proposals
		(id, app_id, server_id, compose_path, service, compose_revision, image, policy_revision,
			require_second_reviewer, submitted_by, created_at, expires_at)
		VALUES ('proposal', 'app', 'dev', ?, 'web', ?, ?, 1, 0, ?, ?, ?)`,
		release.Directory, release.Revision, release.Image, access.User.ID, now, now.Add(time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	start := func(app string) (models.SupervisedRun, error) {
		return s.StartApprovedRelease(t.Context(), access.User.ID, access.Session.ID, "dev", app, "proposal")
	}
	if _, err := start("another-app"); err == nil {
		t.Fatal("proposal escaped its app")
	}
	if _, err := start("app"); !errors.Is(err, ErrReleaseApproval) || calls.Load() != 0 {
		t.Fatal("unapproved release reached the supervisor", err)
	}
	if err := s.DB.Exec("UPDATE deployment_proposals SET approved_at=?,approved_by=? WHERE id='proposal'", now, access.User.ID).Error; err != nil {
		t.Fatal(err)
	}
	old := s.newController
	s.newController = func(guard func() bool) controller {
		f := old(guard).(*fixtureController)
		f.lost = true
		return &rolloutController{fixtureController: f, approved: release}
	}
	first, err := start("app")
	if err == nil || first.ID != ReleaseRunID("proposal") || first.State != "unknown" {
		t.Fatal("unknown acknowledgement lost the reserved run", first.State, err)
	}
	again, err := start("app")
	if err != nil || again.ID != first.ID || calls.Load() != 1 {
		t.Fatal("the same approval ran more than once", err, calls.Load())
	}
	if _, err := s.Start(t.Context(), access.User.ID, access.Session.ID, "dev", strings.Repeat("d", 32), "compose-up", "/opt/another/compose.yml", ""); !errors.Is(err, ErrBusy) {
		t.Fatal("unresolved rollout did not hold the host", err)
	}
	if _, err := s.Start(t.Context(), access.User.ID, access.Session.ID, "dev", strings.Repeat("d", 32), remoteaction.ApprovedRelease, "", ""); err == nil {
		t.Fatal("generic start accepted a release")
	}
	if err := s.DB.Exec("UPDATE deployment_policies SET revision=2 WHERE app_id='app'").Error; err != nil {
		t.Fatal(err)
	}
	if s.Allowed(first) {
		t.Fatal("an outdated approval retained execution authority")
	}
}
