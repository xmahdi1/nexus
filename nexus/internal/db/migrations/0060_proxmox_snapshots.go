package migrations

import "gorm.io/gorm"

func ProxmoxSnapshots(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE proxmox_inventory_profiles ADD COLUMN guest_snapshots integer NOT NULL DEFAULT 0;
		ALTER TABLE inventory_proxmox_resources ADD COLUMN snapshot_parent text NOT NULL DEFAULT '';
		ALTER TABLE inventory_proxmox_resources ADD COLUMN snapshot_time integer NOT NULL DEFAULT 0;
		ALTER TABLE inventory_proxmox_resources ADD COLUMN snapshot_memory integer NOT NULL DEFAULT 0;
		ALTER TABLE inventory_proxmox_resources ADD COLUMN snapshot_base integer NOT NULL DEFAULT 0;
	`).Error
}
