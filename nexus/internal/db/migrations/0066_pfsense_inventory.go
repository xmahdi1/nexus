package migrations

import "gorm.io/gorm"

func PFSenseInventory(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE inventory_policies ADD COLUMN pfsense_network boolean NOT NULL DEFAULT false;
		ALTER TABLE inventory_routes ADD COLUMN destination_zone text NOT NULL DEFAULT '';
	`).Error
}
