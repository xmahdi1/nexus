package migrations

import "gorm.io/gorm"

func InventoryDocumentHistory(tx *gorm.DB) error {
	return tx.Exec(`
CREATE TABLE inventory_document_history (
    server_id text NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    notes text NOT NULL,
    updated_at datetime NOT NULL,
    PRIMARY KEY (server_id, revision)
);
INSERT INTO inventory_document_history (server_id, revision, notes, updated_at)
SELECT server_id, revision, notes, updated_at FROM inventory_documents;
`).Error
}
