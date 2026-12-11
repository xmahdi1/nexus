package migrations

import "gorm.io/gorm"

func DeploymentProposals(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE TABLE deployment_policies (
		app_id text PRIMARY KEY NOT NULL,
		compose_path text NOT NULL,
		service text NOT NULL,
		repository text NOT NULL,
		compose_revision text NOT NULL,
		require_second_reviewer integer NOT NULL,
		revision integer NOT NULL
	)`).Error; err != nil {
		return err
	}
	if err := tx.Exec(`CREATE TABLE deployment_proposals (
		id text PRIMARY KEY NOT NULL,
		app_id text NOT NULL,
		server_id text NOT NULL,
		compose_path text NOT NULL,
		service text NOT NULL,
		compose_revision text NOT NULL,
		image text NOT NULL,
		policy_revision integer NOT NULL,
		require_second_reviewer integer NOT NULL,
		submitted_by text NOT NULL,
		created_at datetime NOT NULL,
		expires_at datetime NOT NULL,
		approved_by text NOT NULL DEFAULT '',
		approved_at datetime
	)`).Error; err != nil {
		return err
	}
	return tx.Exec("CREATE INDEX deployment_proposals_app_history ON deployment_proposals(server_id, app_id, created_at DESC, id DESC)").Error
}
