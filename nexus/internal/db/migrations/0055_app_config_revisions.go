package migrations

import "gorm.io/gorm"

func AppConfigRevisions(tx *gorm.DB) error {
	for _, statement := range []string{
		`ALTER TABLE deployment_policies ADD COLUMN needs_config_review integer NOT NULL DEFAULT 0`,
		`ALTER TABLE deployment_policies ADD COLUMN config_digest text NOT NULL DEFAULT ''`,
		`CREATE TABLE app_config_revisions (
			id text PRIMARY KEY, app_id text NOT NULL, server_id text NOT NULL,
			service text NOT NULL, state text NOT NULL, snapshot_enc text NOT NULL,
			created_at datetime NOT NULL, created_by text NOT NULL,
			FOREIGN KEY (app_id) REFERENCES deployed_apps(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX app_config_history ON app_config_revisions(app_id, created_at DESC)`,
		`CREATE UNIQUE INDEX app_config_pending ON app_config_revisions(app_id) WHERE state='pending'`,
		`CREATE TABLE app_secret_grants (
			id text PRIMARY KEY, app_id text NOT NULL, vault_id text NOT NULL,
			path text NOT NULL, field text NOT NULL, version integer NOT NULL,
			created_at datetime NOT NULL, revoked_at datetime,
			FOREIGN KEY (app_id) REFERENCES deployed_apps(id) ON DELETE CASCADE
		)`,
	} {
		if err := tx.Exec(statement).Error; err != nil {
			return err
		}
	}
	return nil
}
