package migrations

import "gorm.io/gorm"

func InventoryProxyUpstreams(tx *gorm.DB) error {
	return tx.Exec(`CREATE TABLE inventory_proxy_upstreams (
    resource_id text PRIMARY KEY NOT NULL,
    engine text NOT NULL CHECK (engine IN ('nginx','caddy')),
    address text NOT NULL
);`).Error
}
