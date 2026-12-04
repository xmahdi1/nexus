package migrations

import "gorm.io/gorm"

func ManagedVaultSetup(tx *gorm.DB) error {
	return tx.Exec(`CREATE TABLE managed_vault_setup (
		id text PRIMARY KEY NOT NULL CHECK (length(id) = 32),
		operation_id text NOT NULL CHECK (length(operation_id) = 32),
		owner_id text NOT NULL,
		public_key blob NOT NULL CHECK (length(public_key) = 32),
		key_enc text NOT NULL,
		created_at datetime NOT NULL,
		confirmed_at datetime
	)`).Error
}
