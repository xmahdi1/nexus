package migrations

import "gorm.io/gorm"

func ManagedVaultConnections(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE TABLE managed_vault_connections (
		id text PRIMARY KEY NOT NULL CHECK (length(id) = 32),
		server_id text NOT NULL,
		workload_kind text NOT NULL CHECK (workload_kind IN ('systemd','compose')),
		workload text NOT NULL CHECK (length(workload) BETWEEN 1 AND 160),
		path text NOT NULL CHECK (length(path) BETWEEN 1 AND 1024),
		host_key text NOT NULL,
		port integer NOT NULL CHECK (port BETWEEN 1024 AND 65535),
		client_pin blob NOT NULL CHECK (length(client_pin) = 32),
		identity_enc text NOT NULL,
		revision integer NOT NULL CHECK (revision > 0),
		state text NOT NULL CHECK (state IN ('preparing','ready','degraded','revoked')),
		expires_at datetime NOT NULL,
		created_at datetime NOT NULL,
		updated_at datetime NOT NULL,
		revoked_at datetime,
		removed_at datetime CHECK (removed_at IS NULL OR revoked_at IS NOT NULL)
	)`).Error; err != nil {
		return err
	}
	return tx.Exec(`CREATE UNIQUE INDEX managed_vault_active_workload
		ON managed_vault_connections(server_id, workload_kind, workload) WHERE removed_at IS NULL`).Error
}
