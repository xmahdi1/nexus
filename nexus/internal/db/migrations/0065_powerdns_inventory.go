package migrations

import "gorm.io/gorm"

func PowerDNSInventory(tx *gorm.DB) error {
	return tx.Exec(`
		CREATE TABLE powerdns_inventory_profiles (
			id text PRIMARY KEY, server_id text NOT NULL UNIQUE,
			address text NOT NULL, port integer NOT NULL, tls_name text NOT NULL,
			ca_pem text NOT NULL, credential_enc text NOT NULL, zones_json text NOT NULL DEFAULT '[]'
		);
		CREATE TABLE inventory_powerdns_resources (
			resource_id text PRIMARY KEY, appliance text NOT NULL,
			dns_name text NOT NULL, record_type text NOT NULL, value text NOT NULL,
			ttl integer, record_state text NOT NULL, zone_name text NOT NULL
		);
	`).Error
}
