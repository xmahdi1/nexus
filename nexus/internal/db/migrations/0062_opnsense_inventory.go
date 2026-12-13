package migrations

import "gorm.io/gorm"

func OPNsenseInventory(tx *gorm.DB) error {
	return tx.Exec(`
		CREATE TABLE opnsense_inventory_profiles (
			id text PRIMARY KEY, server_id text NOT NULL UNIQUE,
			address text NOT NULL, port integer NOT NULL, tls_name text NOT NULL,
			ca_pem text NOT NULL, credential_enc text NOT NULL, unbound_dns integer NOT NULL
		);
		CREATE TABLE inventory_opnsense_resources (
			resource_id text PRIMARY KEY, appliance text NOT NULL,
			device text NOT NULL, interface_name text NOT NULL, state text NOT NULL,
			address text NOT NULL, destination text NOT NULL, gateway text NOT NULL,
			dns_name text NOT NULL, record_type text NOT NULL
		);
	`).Error
}
