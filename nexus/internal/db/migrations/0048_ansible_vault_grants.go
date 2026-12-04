package migrations

import "gorm.io/gorm"

func AnsibleVaultGrants(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE TABLE ansible_vault_grants (
		id text PRIMARY KEY NOT NULL,
		project_id text NOT NULL,
		vault_id text NOT NULL,
		path text NOT NULL,
		field text NOT NULL,
		version integer NOT NULL CHECK (version > 0),
		created_by text NOT NULL,
		created_at datetime NOT NULL,
		revoked_at datetime
	)`).Error; err != nil {
		return err
	}
	return tx.Exec(`CREATE UNIQUE INDEX ansible_active_vault_grant
		ON ansible_vault_grants(project_id,path,field,version) WHERE revoked_at IS NULL`).Error
}
