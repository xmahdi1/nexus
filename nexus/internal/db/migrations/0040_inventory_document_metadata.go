package migrations

import "gorm.io/gorm"

func InventoryDocumentMetadata(tx *gorm.DB) error {
	for _, table := range []string{"inventory_documents", "inventory_document_history", "inventory_asset_documents"} {
		for _, column := range []string{"summary", "purpose", "owner", "environment", "tags"} {
			if err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " text NOT NULL DEFAULT ''").Error; err != nil {
				return err
			}
		}
	}
	return nil
}
