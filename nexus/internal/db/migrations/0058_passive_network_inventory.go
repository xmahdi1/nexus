package migrations

import "gorm.io/gorm"

func PassiveNetworkInventory(tx *gorm.DB) error {
	if err := tx.Exec("ALTER TABLE inventory_policies ADD COLUMN passive_neighbors integer NOT NULL DEFAULT 0").Error; err != nil {
		return err
	}
	return tx.Exec(`CREATE TABLE inventory_network_neighbors (
		resource_id text PRIMARY KEY, address text NOT NULL, interface_name text NOT NULL, state text NOT NULL
	);
	CREATE INDEX idx_inventory_relationship_source ON inventory_relationships(source_id);
	CREATE INDEX idx_inventory_relationship_target ON inventory_relationships(target_id)`).Error
}
