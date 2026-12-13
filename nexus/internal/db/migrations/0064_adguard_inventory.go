package migrations

import "gorm.io/gorm"

func AdGuardInventory(tx *gorm.DB) error {
	return tx.Exec(`
		CREATE TABLE adguard_inventory_profiles (
			id text PRIMARY KEY, server_id text NOT NULL UNIQUE,
			address text NOT NULL, port integer NOT NULL, tls_name text NOT NULL,
			ca_pem text NOT NULL, credential_enc text NOT NULL
		);
		CREATE TABLE inventory_adguard_resources (
			resource_id text PRIMARY KEY, appliance text NOT NULL,
			dns_name text NOT NULL, record_type text NOT NULL, value text NOT NULL,
			ttl integer, rewrite_state text NOT NULL, rule_status text NOT NULL
		);
	`).Error
}
