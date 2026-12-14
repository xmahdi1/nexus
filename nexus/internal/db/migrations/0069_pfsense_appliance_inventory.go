package migrations

import "gorm.io/gorm"

func PFSenseApplianceInventory(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE inventory_policies ADD COLUMN pfsense_dns boolean NOT NULL DEFAULT false;
		ALTER TABLE inventory_policies ADD COLUMN pfsense_unbound boolean NOT NULL DEFAULT false;
		ALTER TABLE inventory_policies ADD COLUMN pfsense_kea_ipv4 boolean NOT NULL DEFAULT false;
		ALTER TABLE inventory_policies ADD COLUMN pfsense_kea_ipv6 boolean NOT NULL DEFAULT false;
		ALTER TABLE inventory_policies ADD COLUMN pfsense_filter boolean NOT NULL DEFAULT false;
		CREATE TABLE inventory_pfsense_resources (
			resource_id text PRIMARY KEY, address text NOT NULL, expires_at datetime,
			priority integer NOT NULL, record_type text NOT NULL,
			action text NOT NULL, direction text NOT NULL, family text NOT NULL, protocol text NOT NULL,
			interfaces text NOT NULL, source_network text NOT NULL, destination_network text NOT NULL,
			quick boolean NOT NULL, log boolean NOT NULL, tracker text NOT NULL
		);
	`).Error
}
