package migrations

import "gorm.io/gorm"

func ProxmoxGuestTopology(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE proxmox_inventory_profiles ADD COLUMN guest_topology integer NOT NULL DEFAULT 0;
		ALTER TABLE inventory_proxmox_resources ADD COLUMN guest_type text NOT NULL DEFAULT '';
		ALTER TABLE inventory_proxmox_resources ADD COLUMN slot text NOT NULL DEFAULT '';
		ALTER TABLE inventory_proxmox_resources ADD COLUMN target text NOT NULL DEFAULT '';
		ALTER TABLE inventory_proxmox_resources ADD COLUMN vlan integer NOT NULL DEFAULT 0;
	`).Error
}
