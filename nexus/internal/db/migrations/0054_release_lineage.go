package migrations

import "gorm.io/gorm"

func ReleaseLineage(tx *gorm.DB) error {
	if err := tx.Exec("ALTER TABLE deployment_proposals ADD COLUMN source_proposal_id text NOT NULL DEFAULT ''").Error; err != nil {
		return err
	}
	if err := tx.Exec("ALTER TABLE deployment_proposals ADD COLUMN source_kind text NOT NULL DEFAULT ''").Error; err != nil {
		return err
	}
	if err := tx.Exec("ALTER TABLE deployment_proposals ADD COLUMN environment text NOT NULL DEFAULT ''").Error; err != nil {
		return err
	}
	if err := tx.Exec("ALTER TABLE deployment_policies ADD COLUMN environment text NOT NULL DEFAULT ''").Error; err != nil {
		return err
	}
	for _, table := range []string{"deployment_policies", "deployment_proposals"} {
		for _, column := range []string{"require_health", "require_attestation"} {
			if err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " integer NOT NULL DEFAULT 0").Error; err != nil {
				return err
			}
		}
	}
	return nil
}
