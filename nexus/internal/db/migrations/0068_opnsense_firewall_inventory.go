package migrations

import "gorm.io/gorm"

func OPNsenseFirewallInventory(tx *gorm.DB) error {
	return tx.Exec(`
		ALTER TABLE opnsense_inventory_profiles ADD COLUMN firewall_rules boolean NOT NULL DEFAULT false;
		CREATE TABLE inventory_opnsense_firewall_rules (
			resource_id text PRIMARY KEY, appliance text NOT NULL, rule_id text NOT NULL,
			sequence integer NOT NULL, enabled boolean NOT NULL, quick boolean NOT NULL, log boolean NOT NULL,
			action text NOT NULL, direction text NOT NULL, family text NOT NULL, protocol text NOT NULL,
			interfaces text NOT NULL, interface_negated boolean NOT NULL,
			source_network text NOT NULL, source_negated boolean NOT NULL, source_port text NOT NULL,
			destination_network text NOT NULL, destination_negated boolean NOT NULL, destination_port text NOT NULL
		);
	`).Error
}
