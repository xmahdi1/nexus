package db

import (
	"fmt"
	"time"

	"github.com/xmahdi1/nexus/internal/db/migrations"
	"gorm.io/gorm"
)

type migration struct {
	Version int
	Name    string
	Up      func(*gorm.DB) error
}

var schemaMigrations = []migration{
	{1, "legacy_baseline", migrations.Baseline},
	{2, "local_identity", migrations.Identity},
	{3, "revocable_sessions", migrations.Sessions},
	{4, "scoped_authorization", migrations.Authorization},
	{5, "invitation_accounts", migrations.Accounts},
	{6, "operation_audit", migrations.OperationAudit},
	{7, "high_risk_policy", migrations.HighRisk},
	{8, "read_only_inventory", migrations.Inventory},
	{9, "encrypted_deployment_variables", func(tx *gorm.DB) error { return migrations.DeploymentSecrets(tx, nil) }},
	{10, "encrypted_template_definitions", func(tx *gorm.DB) error { return migrations.TemplateSecrets(tx, nil) }},
	{11, "supervised_job_runs", migrations.SupervisedRuns},
	{12, "vault_connections", migrations.VaultConnections},
	{13, "interactive_operations", migrations.InteractiveOperations},
	{14, "inventory_details", migrations.InventoryDetails},
	{15, "ansible_inventory", migrations.AnsibleInventory},
	{16, "ansible_environment", migrations.AnsibleEnvironment},
	{17, "ansible_projects", migrations.AnsibleProjects},
	{18, "github_runners", migrations.GitHubRunners},
	{19, "ansible_execution", migrations.AnsibleExecution},
	{20, "github_connections", migrations.GitHubConnections},
	{21, "github_run_controls", migrations.GitHubRunControls},
	{22, "github_changes", migrations.GitHubChanges},
	{23, "github_webhooks", migrations.GitHubWebhooks},
	{24, "github_organizations", migrations.GitHubOrganizations},
	{25, "ansible_authoring", migrations.AnsibleAuthoring},
	{26, "ansible_presets", migrations.AnsiblePresets},
	{27, "ansible_orchestration", migrations.AnsibleOrchestration},
	{28, "backups", migrations.Backups},
	{29, "backup_management", migrations.BackupManagement},
	{30, "inventory_network", migrations.InventoryNetwork},
	{31, "inventory_documents", migrations.InventoryDocuments},
	{32, "inventory_storage", migrations.InventoryStorage},
	{33, "inventory_docker", migrations.InventoryDocker},
	{34, "inventory_proxy", migrations.InventoryProxy},
	{35, "inventory_controls", migrations.InventoryControls},
	{36, "encrypted_notification_tokens", func(tx *gorm.DB) error { return migrations.NotificationSecrets(tx, nil) }},
	{37, "inventory_asset_documents", migrations.InventoryAssetDocuments},
	{38, "inventory_document_history", migrations.InventoryDocumentHistory},
	{39, "tool_settings", migrations.ToolSettings},
	{40, "inventory_document_metadata", migrations.InventoryDocumentMetadata},
	{41, "inventory_explorer_views", migrations.InventoryExplorerViews},
	{42, "inventory_annotations", migrations.InventoryAnnotations},
	{43, "inventory_gateway_addresses", migrations.InventoryGatewayAddresses},
	{44, "inventory_proxy_upstreams", migrations.InventoryProxyUpstreams},
	{45, "managed_vault_setup", migrations.ManagedVaultSetup},
	{46, "managed_vault_connections", migrations.ManagedVaultConnections},
	{47, "vault_compose_bindings", migrations.VaultComposeBindings},
	{48, "ansible_vault_grants", migrations.AnsibleVaultGrants},
	{49, "inventory_saved_searches", migrations.InventorySavedSearches},
	{50, "inventory_document_sections", migrations.InventoryDocumentSections},
	{51, "deployment_proposals", migrations.DeploymentProposals},
	{52, "github_deployment_proposals", migrations.GitHubDeploymentProposals},
	{53, "app_pipeline_drafts", migrations.AppPipelineDrafts},
	{54, "release_lineage", migrations.ReleaseLineage},
	{55, "app_config_revisions", migrations.AppConfigRevisions},
	{56, "advanced_proxy_rules", migrations.AdvancedProxyRules},
	{57, "proxmox_inventory", migrations.ProxmoxInventory},
	{58, "passive_network_inventory", migrations.PassiveNetworkInventory},
	{59, "proxmox_guest_topology", migrations.ProxmoxGuestTopology},
	{60, "proxmox_snapshots", migrations.ProxmoxSnapshots},
	{61, "proxmox_guest_identity", migrations.ProxmoxGuestIdentity},
	{62, "opnsense_inventory", migrations.OPNsenseInventory},
	{63, "pihole_inventory", migrations.PiHoleInventory},
	{64, "adguard_inventory", migrations.AdGuardInventory},
	{65, "powerdns_inventory", migrations.PowerDNSInventory},
	{66, "pfsense_inventory", migrations.PFSenseInventory},
	{67, "opnsense_kea_inventory", migrations.OPNsenseKeaInventory},
	{68, "opnsense_firewall_inventory", migrations.OPNsenseFirewallInventory},
	{69, "pfsense_appliance_inventory", migrations.PFSenseApplianceInventory},
	{70, "opnsense_dnsmasq_inventory", migrations.OPNsenseDnsmasqInventory},
	{71, "tailnet_inventory", migrations.TailnetInventory},
}

type schemaMigration struct {
	Version   int       `gorm:"primaryKey;autoIncrement:false"`
	Name      string    `gorm:"not null"`
	AppliedAt time.Time `gorm:"not null"`
}

// migrate uses BEGIN IMMEDIATE (configured by Init's SQLite DSN), serializing
// competing startup migrations before reading the version ledger. All pending
// changes and their ledger entries commit together, or roll back together.
func migrate(database *gorm.DB, steps []migration, backup func() error) error {
	for i, step := range steps {
		if step.Version != i+1 || step.Name == "" || step.Up == nil {
			return fmt.Errorf("invalid migration registry at version %d", step.Version)
		}
	}
	return database.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
   version integer PRIMARY KEY, name text NOT NULL, applied_at datetime NOT NULL
  )`).Error; err != nil {
			return fmt.Errorf("migration ledger: %w", err)
		}
		var applied []schemaMigration
		if err := tx.Order("version").Find(&applied).Error; err != nil {
			return err
		}
		for i, entry := range applied {
			if i >= len(steps) || entry.Version != i+1 || entry.Name != steps[i].Name {
				return fmt.Errorf("unsupported or inconsistent database schema at version %d; restore the matching binary or recovery set", entry.Version)
			}
		}
		if len(applied) == len(steps) {
			return nil
		}
		var tables int64
		if err := tx.Raw("SELECT count(*) FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' AND name != 'schema_migrations'").Scan(&tables).Error; err != nil {
			return err
		}
		if tables > 0 {
			if backup == nil {
				return fmt.Errorf("existing database requires a pre-migration backup")
			}
			if err := backup(); err != nil {
				return fmt.Errorf("pre-migration backup failed: %w", err)
			}
		}
		for _, step := range steps[len(applied):] {
			if err := step.Up(tx); err != nil {
				return fmt.Errorf("migration %04d %s: %w", step.Version, step.Name, err)
			}
			if err := tx.Create(&schemaMigration{Version: step.Version, Name: step.Name, AppliedAt: time.Now().UTC()}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
