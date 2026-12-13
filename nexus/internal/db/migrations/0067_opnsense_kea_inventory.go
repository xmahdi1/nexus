package migrations

import "gorm.io/gorm"

func OPNsenseKeaInventory(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE opnsense_inventory_profiles ADD COLUMN kea_ipv4 boolean NOT NULL DEFAULT false;
		ALTER TABLE opnsense_inventory_profiles ADD COLUMN kea_ipv6 boolean NOT NULL DEFAULT false;
		ALTER TABLE inventory_opnsense_resources ADD COLUMN lease_expires_at datetime;
	`).Error
}
