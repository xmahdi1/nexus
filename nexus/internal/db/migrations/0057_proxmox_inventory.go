package migrations

import "gorm.io/gorm"

func ProxmoxInventory(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE TABLE proxmox_inventory_profiles (
		id text PRIMARY KEY, server_id text NOT NULL UNIQUE,
		node text NOT NULL, cluster_scope integer NOT NULL,
		tls_name text NOT NULL, ca_pem text NOT NULL, token_enc text NOT NULL,
		created_at datetime NOT NULL
	)`).Error; err != nil {
		return err
	}
	return tx.Exec(`CREATE TABLE inventory_proxmox_resources (
		resource_id text PRIMARY KEY, node text NOT NULL, object_type text NOT NULL,
		name text NOT NULL, guest_id integer NOT NULL, state text NOT NULL,
		cpus integer NOT NULL, memory_bytes integer NOT NULL, capacity_bytes integer NOT NULL,
		used_bytes integer NOT NULL, driver text NOT NULL, shared integer NOT NULL
	)`).Error
}
