package migrations

import "gorm.io/gorm"

func InventoryGatewayAddresses(tx *gorm.DB) error {
	return tx.Exec(`CREATE TABLE inventory_gateway_addresses (
    resource_id text PRIMARY KEY NOT NULL,
    interface_name text NOT NULL,
    address text NOT NULL,
    route_family integer NOT NULL CHECK (route_family IN (4,6))
);`).Error
}
