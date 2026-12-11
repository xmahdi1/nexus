package db

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/models"
)

func TestDeploymentProposalUpgradeAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deployment.db")
	old := openFixture(t, path)
	if err := migrate(old, schemaMigrations[:51], nil); err != nil {
		t.Fatal(err)
	}
	app := models.DeployedApp{ID: "existing", ServerID: "fixture", Name: "web", ComposePath: "/opt/existing"}
	if err := old.Create(&app).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := old.Exec(`INSERT INTO deployment_policies
		(app_id, compose_path, service, repository, compose_revision, require_second_reviewer, revision)
		VALUES (?, ?, 'web', 'ghcr.io/fixture/web', 'fixture revision', 1, 1)`, app.ID, app.ComposePath).Error; err != nil {
		t.Fatal(err)
	}
	if err := old.Exec(`INSERT INTO deployment_proposals
		(id, app_id, server_id, compose_path, service, compose_revision, image, policy_revision,
		 require_second_reviewer, submitted_by, created_at, expires_at, approved_by, approved_at)
		VALUES ('proposal', ?, ?, ?, 'web', 'fixture revision', 'fixture image', 1, 1, 'submitter', ?, ?, 'reviewer', ?)`,
		app.ID, app.ServerID, app.ComposePath, now, now.Add(time.Hour), now).Error; err != nil {
		t.Fatal(err)
	}
	current, err := Init(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved models.DeployedApp
	if err := current.First(&saved, "id=?", app.ID).Error; err != nil || saved.ComposePath != app.ComposePath {
		t.Fatal(saved, err)
	}
	var source struct {
		GitHubRunID string `gorm:"column:github_run_id"`
	}
	if err := current.Raw("SELECT github_run_id FROM deployment_proposals WHERE id='proposal'").Scan(&source).Error; err != nil || source.GitHubRunID != "" {
		t.Fatal(source, err)
	}
	connection, _ := current.DB()
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Init(path)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ = reopened.DB()
	defer connection.Close()
	var reviewer string
	if err := reopened.Raw("SELECT approved_by FROM deployment_proposals WHERE id='proposal' AND app_id=?", app.ID).Scan(&reviewer).Error; err != nil || reviewer != "reviewer" {
		t.Fatal(reviewer, err)
	}
}
