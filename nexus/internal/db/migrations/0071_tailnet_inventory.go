package migrations

import "gorm.io/gorm"

func TailnetInventory(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE inventory_policies ADD COLUMN tailnet_peers boolean NOT NULL DEFAULT false;
		CREATE TABLE tailnet_inventory_profiles (
			id text PRIMARY KEY, server_id text NOT NULL, provider text NOT NULL CHECK(provider IN ('tailscale', 'headscale')),
			address text NOT NULL, port integer NOT NULL, tls_name text NOT NULL, ca_pem text NOT NULL,
			tailnet text NOT NULL, client_id text NOT NULL, credential_enc text NOT NULL,
			UNIQUE(server_id, provider)
		);
		CREATE TABLE inventory_tailnet_resources (
			resource_id text PRIMARY KEY, provider text NOT NULL, network text NOT NULL, dns_name text NOT NULL,
			addresses text, tags text, status text NOT NULL, approval text NOT NULL, last_seen datetime, expires_at datetime
		);
	`).Error
}
