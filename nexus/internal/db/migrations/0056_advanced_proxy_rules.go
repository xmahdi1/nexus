package migrations

import "gorm.io/gorm"

func AdvancedProxyRules(tx *gorm.DB) error {
	for _, column := range []string{"advanced_config", "advanced_pending"} {
		if !tx.Migrator().HasColumn("proxy_rules", column) {
			if err := tx.Exec("ALTER TABLE proxy_rules ADD COLUMN " + column + " text NOT NULL DEFAULT ''").Error; err != nil {
				return err
			}
		}
	}
	return nil
}
