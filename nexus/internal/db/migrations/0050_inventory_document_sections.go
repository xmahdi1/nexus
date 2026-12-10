package migrations

import "gorm.io/gorm"

func InventoryDocumentSections(tx *gorm.DB) error {
	for _, table := range []string{"inventory_documents", "inventory_document_history", "inventory_asset_documents"} {
		for _, column := range []string{"access_notes", "maintenance_windows", "known_issues", "disaster_recovery"} {
			if err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " text NOT NULL DEFAULT ''").Error; err != nil {
				return err
			}
		}
	}
	return nil
}
