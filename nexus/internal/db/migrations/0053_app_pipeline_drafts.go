package migrations

import "gorm.io/gorm"

func AppPipelineDrafts(tx *gorm.DB) error {
	return tx.Exec(`CREATE TABLE app_pipeline_drafts (
		app_id text NOT NULL,
		server_id text NOT NULL,
		revision integer NOT NULL,
		checks text NOT NULL,
		updated_by text NOT NULL,
		updated_at datetime NOT NULL,
		PRIMARY KEY(app_id, revision)
	)`).Error
}
