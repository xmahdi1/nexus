package migrations

import "gorm.io/gorm"

func GitHubDeploymentProposals(tx *gorm.DB) error {
	for table, columns := range map[string][]string{
		"deployment_policies":  {"github_repository", "github_repository_id", "github_workflow", "github_branch", "github_target", "github_sponsor", "github_server"},
		"deployment_proposals": {"github_repository", "github_run_id", "github_run_attempt", "github_commit"},
	} {
		for _, column := range columns {
			if err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " text NOT NULL DEFAULT ''").Error; err != nil {
				return err
			}
		}
	}
	return tx.Exec("CREATE UNIQUE INDEX deployment_policies_github_target ON deployment_policies(github_target) WHERE github_target<>''").Error
}
