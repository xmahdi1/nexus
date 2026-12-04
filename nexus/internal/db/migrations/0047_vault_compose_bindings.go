package migrations

import "gorm.io/gorm"

func VaultComposeBindings(tx *gorm.DB) error {
	if err := tx.Exec(`ALTER TABLE managed_vault_connections ADD COLUMN compose_app_id text NOT NULL DEFAULT '';
		ALTER TABLE managed_vault_connections ADD COLUMN compose_target text NOT NULL DEFAULT ''`).Error; err != nil {
		return err
	}
	return tx.Exec(`CREATE UNIQUE INDEX managed_vault_compose_app
		ON managed_vault_connections(server_id, compose_app_id)
		WHERE removed_at IS NULL AND workload_kind='compose'`).Error
}
