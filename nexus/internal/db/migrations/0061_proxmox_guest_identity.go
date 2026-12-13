package migrations

import "gorm.io/gorm"

func ProxmoxGuestIdentity(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE inventory_proxmox_resources ADD COLUMN guest_uid text NOT NULL DEFAULT '';
		ALTER TABLE inventory_proxmox_resources ADD COLUMN guest_registration_ms integer NOT NULL DEFAULT 0;
	`).Error
}
