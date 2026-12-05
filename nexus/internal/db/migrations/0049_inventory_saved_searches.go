package migrations

import "gorm.io/gorm"

func InventorySavedSearches(tx *gorm.DB) error {
	return tx.Exec(`
CREATE TABLE inventory_saved_searches (
    id text PRIMARY KEY NOT NULL,
    actor_id text NOT NULL,
    name text NOT NULL COLLATE NOCASE,
    query text NOT NULL,
    UNIQUE (actor_id, name)
);`).Error
}
