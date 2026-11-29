package migrations

import "gorm.io/gorm"

func InventoryAssetDocuments(tx *gorm.DB) error {
	return tx.Exec(`
CREATE TABLE inventory_asset_documents (
    resource_id text NOT NULL REFERENCES inventory_resources(id) ON DELETE CASCADE,
    revision integer NOT NULL CHECK (revision > 0),
    notes text NOT NULL,
    updated_at datetime NOT NULL,
    PRIMARY KEY (resource_id, revision)
);`).Error
}
