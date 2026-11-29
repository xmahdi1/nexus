package migrations

import "gorm.io/gorm"

func InventoryExplorerViews(tx *gorm.DB) error {
	return tx.Exec(`
CREATE TABLE inventory_explorer_views (
    id text PRIMARY KEY NOT NULL,
    actor_id text NOT NULL,
    name text NOT NULL COLLATE NOCASE,
    server_id text NOT NULL,
    mode text NOT NULL,
    layer text NOT NULL,
    state text NOT NULL,
    group_by text NOT NULL,
    zoom integer NOT NULL CHECK (zoom BETWEEN 50 AND 160),
    UNIQUE (actor_id, name)
);`).Error
}
