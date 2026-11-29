package migrations

import "gorm.io/gorm"

func InventoryAnnotations(tx *gorm.DB) error {
	return tx.Exec(`
CREATE TABLE inventory_resource_labels (
    resource_id text PRIMARY KEY NOT NULL REFERENCES inventory_resources(id) ON DELETE CASCADE,
    label text NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    updated_by text NOT NULL,
    updated_at datetime NOT NULL
);
CREATE TABLE inventory_explorer_pins (
    actor_id text NOT NULL,
    resource_id text NOT NULL REFERENCES inventory_resources(id) ON DELETE CASCADE,
    created_at datetime NOT NULL,
    PRIMARY KEY (actor_id, resource_id)
);
ALTER TABLE inventory_explorer_views ADD COLUMN pinned_only numeric NOT NULL DEFAULT 0;
`).Error
}
