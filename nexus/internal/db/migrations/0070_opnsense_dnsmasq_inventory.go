package migrations

import "gorm.io/gorm"

func OPNsenseDnsmasqInventory(tx *gorm.DB) error {
	return tx.Exec(`ALTER TABLE opnsense_inventory_profiles ADD COLUMN dnsmasq_dhcp boolean NOT NULL DEFAULT false`).Error
}
