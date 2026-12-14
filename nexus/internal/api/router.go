package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/xmahdi1/nexus/internal/ansible"
	"github.com/xmahdi1/nexus/internal/api/handlers"
	nexusMW "github.com/xmahdi1/nexus/internal/api/middleware"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/automation"
	"github.com/xmahdi1/nexus/internal/backups"
	"github.com/xmahdi1/nexus/internal/buildinfo"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/docker"
	"github.com/xmahdi1/nexus/internal/filemanager"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/httpx"
	"github.com/xmahdi1/nexus/internal/metrics"
	"github.com/xmahdi1/nexus/internal/monitor"
	"github.com/xmahdi1/nexus/internal/operations"
	"github.com/xmahdi1/nexus/internal/proxy"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"github.com/xmahdi1/nexus/internal/static"
	"github.com/xmahdi1/nexus/internal/templates"
	"github.com/xmahdi1/nexus/internal/terminal"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
	"github.com/xmahdi1/nexus/internal/vaultconnect"
	"gorm.io/gorm"
)

func NewRouter(db *gorm.DB, cfg *config.Config, pool *nexusssh.Pool, mon *monitor.Monitor) http.Handler {
	return NewRouterWithManagedAnsible(db, cfg, pool, mon, nil, nil)
}

func NewRouterWithManagedAnsible(db *gorm.DB, cfg *config.Config, pool *nexusssh.Pool, mon *monitor.Monitor, managed *ansible.Runtime, runtimeClient *toolruntime.Client) http.Handler {
	return NewRouterWithManagedTools(db, cfg, pool, mon, managed, runtimeClient, toolruntime.Installation{})
}

func NewRouterWithManagedTools(db *gorm.DB, cfg *config.Config, pool *nexusssh.Pool, mon *monitor.Monitor, managed *ansible.Runtime, runtimeClient *toolruntime.Client, installation toolruntime.Installation, connectors ...*vaultconnect.Service) http.Handler {
	nexusMW.SetTrustProxy(cfg.TrustProxy)

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(nexusMW.RequestLog)
	r.Use(nexusMW.Recoverer)
	r.Use(middleware.CleanPath)
	r.Use(nexusMW.Security(cfg))
	r.Use(corsMiddleware)
	ansibleService := &automation.InventoryService{DB: db, Sessions: auth.NewService(db, cfg)}
	r.Use(nexusMW.Management(auth.NewService(db, cfg), authorization.New(db), nexusMW.InventorySession(ansibleService, cfg.AutomationEnabled)))

	r.Get("/health/live", liveness)
	r.Get("/health/ready", readiness(db))

	authH := handlers.NewAuthHandler(cfg, db)
	policyH := handlers.NewAuthorizationHandler(db, cfg)
	managedVault := runtimeClient != nil && installation.VaultDir != ""
	toolsH := &handlers.ToolSettingsHandler{DB: db, Config: cfg, Runtime: runtimeClient, ManagedVault: managedVault}
	accountsH := handlers.NewAccountHandler(db, cfg)
	serversH := handlers.NewServersHandler(db, cfg.EncryptionKey, pool, mon)
	metricsH := metrics.NewHandler(db, cfg.EncryptionKey, pool)
	dockerH := handlers.NewDockerHandler(db, cfg.EncryptionKey, pool, cfg.OperationSupervisionEnabled)
	composeH := handlers.NewComposeHandler(db, cfg.EncryptionKey, pool, cfg.OperationSupervisionEnabled)
	filesH := filemanager.NewHandler(db, cfg.EncryptionKey, pool)
	termH := terminal.NewHandler(db, cfg.EncryptionKey, pool, cfg.EncryptionKey)
	logsH := docker.NewLogsHandler(db, cfg.EncryptionKey, pool, cfg.EncryptionKey)
	proxyH := proxy.NewHandler(db, cfg.EncryptionKey, pool, cfg.ACME)
	svcH := handlers.NewServicesHandler(db)
	monH := handlers.NewMonitorHandler(db, mon, cfg.EncryptionKey)
	tplH := templates.NewHandler(db, cfg.EncryptionKey, pool, managedVault)
	tplH.ConfigureVault(runtimeClient, auth.NewService(db, cfg))
	operationService := operations.New(db, cfg.EncryptionKey, pool, auth.NewService(db, cfg), cfg.OperationSupervisionEnabled, cfg.AutomationEnabled)
	deliveryH := &handlers.DeploymentProposalsHandler{DB: db, GitHubEnabled: cfg.AutomationEnabled, Operations: operationService}
	cronH := handlers.NewCronHandler(db, cfg.EncryptionKey, pool)
	execH := handlers.NewExecHandler(db, cfg.EncryptionKey, pool)
	tasksH := handlers.NewTasksHandler(db, cfg.JobSupervisionEnabled)
	runsH := handlers.NewSupervisedRunsHandler(db, cfg.EncryptionKey, pool)
	operationsH := handlers.NewOperationsHandler(operationService)
	fwH := handlers.NewFirewallHandler(db, []byte(cfg.EncryptionKey), pool)

	r.With(nexusMW.LoginRateLimit).Post("/api/auth/login", authH.Login)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/mfa/verify", authH.MFAVerify)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/mfa/recovery", accountsH.RecoveryLogin)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/invitations/accept", accountsH.Accept)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/reset/info", accountsH.ResetInfo)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/reset/password", accountsH.ResetPassword)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/reset/mfa/setup", accountsH.ResetMFASetup)
	r.With(nexusMW.LoginRateLimit).Post("/api/auth/reset/mfa/confirm", accountsH.ResetMFAConfirm)

	githubService := &githubactions.Service{DB: db, Key: cfg.EncryptionKey, Sessions: auth.NewService(db, cfg), Enabled: cfg.AutomationEnabled, Client: githubactions.New()}
	r.Method("POST", "/api/hooks/github/{endpoint}", handlers.NewGitHubWebhookHandler(githubService))
	r.Post(authorization.GitHubProposalPath, handlers.NewGitHubDeploymentProposalsHandler(*deliveryH, githubactions.NewWorkflowVerifier()).ServeHTTP)
	r.Group(func(r chi.Router) {
		githubH := &handlers.GitHubActionsHandler{Service: githubService}
		for _, route := range []struct{ method, path, action string }{
			{"GET", "/api/servers/{id}/github/organizations", "organizations"},
			{"POST", "/api/servers/{id}/github/organizations", "organization-create"},
			{"POST", "/api/servers/{id}/github/organizations/{organizationId}/disable", "organization-disable"},
			{"POST", "/api/servers/{id}/github/organizations/{organizationId}/runners", "organization-runners"},
			{"POST", "/api/servers/{id}/github/organizations/{organizationId}/runners/remove", "organization-remove"},
			{"POST", "/api/servers/{id}/github/organizations/{organizationId}/registration-token", "organization-register"},
			{"GET", "/api/servers/{id}/github/organization-changes", "organization-changes"},
			{"GET", "/api/servers/{id}/github/connections/{connectionId}/webhook", "webhook"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/webhook", "webhook-rotate"},
			{"DELETE", "/api/servers/{id}/github/connections/{connectionId}/webhook", "webhook-disable"},
			{"GET", "/api/servers/{id}/github/connections/{connectionId}/events", "webhook-events"},
			{"GET", "/api/servers/{id}/github/connections", "list"},
			{"POST", "/api/servers/{id}/github/connections", "create"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/disable", "disable"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/workflows", "workflows"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/dispatch", "dispatch"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs", "runs"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/pipeline-activity", "pipeline-activity"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs/{runId}/jobs", "jobs"},
			{"GET", "/api/servers/{id}/github/dispatches", "history"},
			{"GET", "/api/servers/{id}/github/cancellations", "cancellations"},
			{"GET", "/api/servers/{id}/github/changes", "changes"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/provider-runners", "provider-runners"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/provider-runners/remove", "runner-remove"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/workflow-file", "workflow-read"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/workflow-branches", "workflow-branches"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/workflow-change", "workflow-publish"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs/{runId}", "run"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs/{runId}/cancel", "cancel"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs/{runId}/artifacts", "artifacts"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs/{runId}/artifacts/{artifactId}/download", "artifact-download"},
			{"POST", "/api/servers/{id}/github/connections/{connectionId}/runs/{runId}/jobs/{jobId}/logs", "job-log"},
		} {
			r.Method(route.method, route.path, nexusMW.AnsibleRateLimit(githubH.Serve(route.action)))
			shared := "/api/automation/github" + strings.TrimPrefix(route.path, "/api/servers/{id}/github")
			r.Method(route.method, shared, nexusMW.AnsibleRateLimit(githubH.Serve(route.action)))
		}
		ansibleRuntime := managed
		ansiblePath := func(path string) string { return path }
		if ansibleRuntime == nil {
			projects := &ansible.Service{DB: db, Key: cfg.EncryptionKey, Sessions: auth.NewService(db, cfg), Enabled: cfg.AutomationEnabled, VaultEnabled: cfg.VaultEnabled, Repositories: githubService}
			ansibleRuntime = ansible.NewRuntime(projects, pool, cfg.OperationSupervisionEnabled)
		} else {
			ansibleRuntime.Repositories = githubService
			ansiblePath = func(path string) string {
				return "/api/automation/ansible" + strings.TrimPrefix(path, "/api/servers/{id}/ansible")
			}
		}
		projectsH := &handlers.AnsibleProjectsHandler{Service: ansibleRuntime.Service}
		if managed != nil && runtimeClient != nil {
			r.With(nexusMW.AnsibleRateLimit).Post("/api/automation/ansible/collections", projectsH.StageCollection(runtimeClient))
		}
		if managed != nil && managedVault {
			r.Get("/api/automation/ansible/projects/{projectId}/vault-grants", projectsH.ListVaultGrants)
			r.With(nexusMW.CredentialRateLimit).Post("/api/automation/ansible/projects/{projectId}/vault-grants", projectsH.GrantVault)
			r.With(nexusMW.CredentialRateLimit).Post("/api/automation/ansible/projects/{projectId}/vault-grants/{grantId}/revoke", projectsH.RevokeVault)
		}
		ansibleRunsH := &handlers.AnsibleRunsHandler{Runtime: ansibleRuntime}
		for _, route := range []struct{ method, path, action string }{
			{"GET", "/api/servers/{id}/ansible/queue", "queue"},
			{"POST", "/api/servers/{id}/ansible/plans/{planId}/queue", "enqueue"},
			{"POST", "/api/servers/{id}/ansible/queue/{queueId}/cancel", "cancel-queue"},
			{"POST", "/api/servers/{id}/ansible/plans/{planId}/run", "start"},
			{"GET", "/api/servers/{id}/ansible/runs", "list"},
			{"POST", "/api/servers/{id}/ansible/runs/{rid}/inspect", "inspect"},
			{"POST", "/api/servers/{id}/ansible/runs/{rid}/cancel", "cancel"},
			{"DELETE", "/api/servers/{id}/ansible/runs/{rid}/artifacts", "release"},
		} {
			r.Method(route.method, ansiblePath(route.path), nexusMW.AnsibleRateLimit(ansibleRunsH.Serve(route.action)))
		}
		for _, route := range []struct{ method, path, action string }{
			{"GET", "/api/servers/{id}/ansible/schedules", "schedules"},
			{"POST", "/api/servers/{id}/ansible/schedules", "create-schedule"},
			{"POST", "/api/servers/{id}/ansible/schedules/{scheduleId}", "set-schedule"},
			{"GET", "/api/servers/{id}/ansible/presets", "presets"},
			{"POST", "/api/servers/{id}/ansible/presets", "create-preset"},
			{"POST", "/api/servers/{id}/ansible/presets/{presetId}/content", "preset-content"},
			{"POST", "/api/servers/{id}/ansible/presets/{presetId}/prepare", "prepare-preset"},
			{"POST", "/api/servers/{id}/ansible/presets/{presetId}/archive", "archive-preset"},
			{"GET", "/api/servers/{id}/ansible/templates", "templates"},
			{"POST", "/api/servers/{id}/ansible/templates", "create-template"},
			{"POST", "/api/servers/{id}/ansible/templates/{templateId}/content", "template-content"},
			{"POST", "/api/servers/{id}/ansible/templates/{templateId}/archive", "archive-template"},
			{"POST", "/api/servers/{id}/ansible/projects/{projectId}/revisions/import", "import-revision"},
			{"GET", "/api/servers/{id}/ansible/projects", "projects"},
			{"POST", "/api/servers/{id}/ansible/projects", "create-project"},
			{"POST", "/api/servers/{id}/ansible/projects/{projectId}/archive", "archive"},
			{"GET", "/api/servers/{id}/ansible/projects/{projectId}/revisions", "revisions"},
			{"POST", "/api/servers/{id}/ansible/projects/{projectId}/revisions", "create-revision"},
			{"POST", "/api/servers/{id}/ansible/projects/{projectId}/revisions/{revisionId}/content", "revision-content"},
			{"POST", "/api/servers/{id}/ansible/projects/{projectId}/plans", "prepare"},
			{"GET", "/api/servers/{id}/ansible/plans", "plans"},
			{"GET", "/api/servers/{id}/ansible/plans/{planId}", "plan"},
			{"POST", "/api/servers/{id}/ansible/plans/{planId}/content", "plan-content"},
			{"POST", "/api/servers/{id}/ansible/plans/{planId}/approve", "approve"},
			{"POST", "/api/servers/{id}/ansible/plans/{planId}/cancel", "cancel"},
		} {
			r.Method(route.method, ansiblePath(route.path), nexusMW.AnsibleRateLimit(projectsH.Serve(route.action)))
		}
		backupsH := &handlers.BackupsHandler{Runtime: backups.Configured(db, cfg, pool)}
		for _, prefix := range []string{"/api/servers/{id}/backups", "/api/backups/nexus"} {
			for _, route := range []struct{ method, path, action string }{
				{"GET", "/policies", "policies"}, {"POST", "/policies", "create"},
				{"GET", "/health", "health"}, {"POST", "/coverage", "coverage"},
				{"GET", "/policies/{policyId}/settings", "settings"}, {"PUT", "/policies/{policyId}/settings", "save-settings"},
				{"POST", "/policies/{policyId}/schedule", "schedule"}, {"POST", "/policies/{policyId}/archive", "archive"},
				{"POST", "/policies/{policyId}/runs", "start"}, {"POST", "/discover", "discover"},
				{"GET", "/runs", "runs"}, {"POST", "/runs/{rid}/inspect", "inspect"}, {"POST", "/runs/{rid}/cancel", "cancel"}, {"POST", "/runs/{rid}/cleanup", "release"},
			} {
				r.Method(route.method, prefix+route.path, nexusMW.AnsibleRateLimit(backupsH.Serve(route.action)))
			}
		}
		ansibleH := &handlers.AnsibleInventoryHandler{Service: ansibleService, Enabled: cfg.AutomationEnabled}
		r.Get("/api/automation/ansible/groups", ansibleH.Groups)
		r.Get("/api/automation/ansible/inventory", ansibleH.Inventory)
		r.Get("/api/automation/ansible/preview", ansibleH.Preview)
		r.Get("/api/automation/ansible/tokens", ansibleH.List)
		r.With(nexusMW.CredentialRateLimit).Post("/api/automation/ansible/tokens", ansibleH.Issue)
		r.Delete("/api/automation/ansible/tokens/{tokenId}", ansibleH.Revoke)

		r.Post("/api/auth/logout", authH.Logout)
		r.Get("/api/users", accountsH.Users)
		r.Get("/api/users/invitations", accountsH.Invitations)
		r.With(nexusMW.CredentialRateLimit).Post("/api/users/invitations", accountsH.Invite)
		r.With(nexusMW.CredentialRateLimit).Delete("/api/users/invitations/{inviteId}", accountsH.RevokeInvite)
		r.With(nexusMW.CredentialRateLimit).Patch("/api/users/{uid}", accountsH.Status)
		r.With(nexusMW.CredentialRateLimit).Post("/api/users/{uid}/resets", accountsH.Reset)
		r.With(nexusMW.CredentialRateLimit).Post("/api/users/{uid}/unlock", accountsH.Unlock)
		r.With(nexusMW.CredentialRateLimit).Post("/api/auth/mfa/recovery-codes", accountsH.Regenerate)
		r.Get("/api/auth/me", authH.Me)
		r.Get("/api/version", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(buildinfo.Current())
		})
		r.Get("/api/features", toolsH.Features)
		r.Get("/api/settings/tools", toolsH.Read)
		r.Put("/api/settings/tools/{tool}", toolsH.Update)
		if managedVault {
			vaultSetup := &handlers.ManagedVaultHandler{
				DB: db, Sessions: auth.NewService(db, cfg), Runtime: runtimeClient,
				Installation: installation.ID, Key: cfg.EncryptionKey,
			}
			r.Get("/api/vault/setup", vaultSetup.Status)
			r.With(nexusMW.CredentialRateLimit).Post("/api/vault/setup", vaultSetup.Bootstrap)
			r.With(nexusMW.CredentialRateLimit).Post("/api/vault/recovery-confirm", vaultSetup.ConfirmRecovery)
			r.With(nexusMW.CredentialRateLimit).Post("/api/vault/unseal", vaultSetup.Unseal)
			r.With(nexusMW.CredentialRateLimit).Post("/api/vault/snapshot", vaultSetup.Snapshot)
			r.Get("/api/vault/restore", vaultSetup.RestoreStatus)
			r.With(nexusMW.CredentialRateLimit).Post("/api/vault/restore", vaultSetup.RestoreSnapshot)
			r.With(nexusMW.CredentialRateLimit).Post("/api/vault/restore-review", vaultSetup.ReviewRestore)
			if len(connectors) == 1 && connectors[0] != nil {
				connections := handlers.ManagedVaultConnections(vaultSetup, connectors[0])
				r.Get("/api/vault/connections", connections.List)
				r.With(nexusMW.VaultRateLimit).Get("/api/vault/connections/compose-targets", connections.ComposeTargets)
				r.With(nexusMW.CredentialRateLimit).Post("/api/vault/connections", connections.Attach)
				r.With(nexusMW.CredentialRateLimit).Post("/api/vault/connections/{connectionId}/revoke", connections.Revoke)
				r.With(nexusMW.CredentialRateLimit).Post("/api/vault/connections/{connectionId}/cleanup", connections.Cleanup)
				r.With(nexusMW.CredentialRateLimit).Post("/api/vault/connections/{connectionId}/rotate", connections.Rotate)
			}
			for _, action := range []string{"list", "metadata", "read", "write"} {
				r.With(nexusMW.VaultRateLimit).Post("/api/vault/kv/"+action, vaultSetup.KV(action))
			}
		}
		for _, action := range remoteaction.Catalog() {
			if action.Route == "" || action.ID == "github-runner" || (managed != nil && strings.HasPrefix(action.ID, "ansible-environment-")) {
				continue
			}
			r.Post("/api/servers/{id}/operations/"+action.Route, operationsH.Start(action.ID))
		}
		r.With(nexusMW.AnsibleRateLimit).Post("/api/servers/{id}/operations/github/runner/start", operationsH.StartRunner)
		r.Get("/api/servers/{id}/github/runners", operationsH.Runners)
		r.Get("/api/servers/{id}/operations/runs", operationsH.List)
		r.Get("/api/servers/{id}/operations/runs/{rid}", operationsH.Read)
		r.Post("/api/servers/{id}/operations/runs/{rid}/inspect", operationsH.Inspect)
		r.Post("/api/servers/{id}/operations/runs/{rid}/cancel", operationsH.Cancel)
		r.Delete("/api/servers/{id}/operations/runs/{rid}/artifacts", operationsH.Release)
		vaultH := handlers.NewVaultHandler(db, cfg.EncryptionKey, pool, cfg.VaultEnabled)
		r.Get("/api/servers/{id}/vault", vaultH.Read)
		r.Put("/api/servers/{id}/vault", vaultH.Save)
		r.Delete("/api/servers/{id}/vault", vaultH.Delete)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/inspect", vaultH.Inspect)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/access/auth", vaultH.AuthMethods)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/access/policies", vaultH.Policies)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/access/policy", vaultH.Policy)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/access/capabilities", vaultH.Capabilities)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/kv/list", vaultH.KVList)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/kv/metadata", vaultH.KVMetadata)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/kv/read", vaultH.KVRead)
		r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/kv/write", vaultH.KVWrite)
		r.Get("/api/servers/{id}/vault/admin/operations", vaultH.AdminOperations)
		for _, op := range vault.AdminOperations() {
			r.With(nexusMW.VaultRateLimit).Post("/api/servers/{id}/vault/admin/"+op.ID, vaultH.Admin(op.ID))
		}
		inventoryH := handlers.NewInventoryHandler(db, cfg, pool)
		r.Delete("/api/inventory/explorer/pins", inventoryH.Annotations)
		r.Get("/api/servers/{id}/inventory/resources/{resource}/annotations", inventoryH.Annotations)
		r.Put("/api/servers/{id}/inventory/resources/{resource}/annotations", inventoryH.Annotations)
		r.Put("/api/servers/{id}/inventory/resources/{resource}/pin", inventoryH.Annotations)
		r.Get("/api/servers/{id}/inventory/resources/{resource}/impact", inventoryH.Impact)
		r.Get("/api/servers/{id}/inventory/resources/{resource}/map", inventoryH.InfrastructureMap)
		r.Get("/api/inventory/explorer", inventoryH.Explorer)
		r.Get("/api/inventory/explorer/views", inventoryH.ExplorerViews)
		r.Post("/api/inventory/explorer/views", inventoryH.ExplorerViews)
		r.Delete("/api/inventory/explorer/views/{viewId}", inventoryH.ExplorerViews)
		r.Get("/api/inventory/search", inventoryH.Search)
		r.Get("/api/inventory/searches", inventoryH.SavedSearches)
		r.Post("/api/inventory/searches", inventoryH.SavedSearches)
		r.Delete("/api/inventory/searches/{searchId}", inventoryH.SavedSearches)
		r.Get("/api/servers/{id}/inventory", inventoryH.Read)
		r.Get("/api/servers/{id}/inventory/policy", inventoryH.Policy)
		r.Put("/api/servers/{id}/inventory/policy", inventoryH.Policy)
		r.Get("/api/servers/{id}/inventory/proxmox", inventoryH.Proxmox)
		r.Put("/api/servers/{id}/inventory/proxmox", inventoryH.Proxmox)
		r.Delete("/api/servers/{id}/inventory/proxmox", inventoryH.Proxmox)
		r.Get("/api/servers/{id}/inventory/opnsense", inventoryH.OPNsense)
		r.Put("/api/servers/{id}/inventory/opnsense", inventoryH.OPNsense)
		r.Delete("/api/servers/{id}/inventory/opnsense", inventoryH.OPNsense)
		r.Get("/api/servers/{id}/inventory/pihole", inventoryH.PiHole)
		r.Put("/api/servers/{id}/inventory/pihole", inventoryH.PiHole)
		r.Delete("/api/servers/{id}/inventory/pihole", inventoryH.PiHole)
		r.Get("/api/servers/{id}/inventory/adguard", inventoryH.AdGuard)
		r.Put("/api/servers/{id}/inventory/adguard", inventoryH.AdGuard)
		r.Delete("/api/servers/{id}/inventory/adguard", inventoryH.AdGuard)
		r.Get("/api/servers/{id}/inventory/powerdns", inventoryH.PowerDNS)
		r.Put("/api/servers/{id}/inventory/powerdns", inventoryH.PowerDNS)
		r.Delete("/api/servers/{id}/inventory/powerdns", inventoryH.PowerDNS)
		r.Get("/api/servers/{id}/inventory/tailscale", inventoryH.Tailscale)
		r.Put("/api/servers/{id}/inventory/tailscale", inventoryH.Tailscale)
		r.Delete("/api/servers/{id}/inventory/tailscale", inventoryH.Tailscale)
		r.Get("/api/servers/{id}/inventory/headscale", inventoryH.Headscale)
		r.Put("/api/servers/{id}/inventory/headscale", inventoryH.Headscale)
		r.Delete("/api/servers/{id}/inventory/headscale", inventoryH.Headscale)
		r.Get("/api/servers/{id}/inventory/relationships", inventoryH.Relationships)
		r.Get("/api/servers/{id}/inventory/history", inventoryH.History)
		r.Get("/api/servers/{id}/inventory/documentation", inventoryH.Documentation)
		r.Put("/api/servers/{id}/inventory/documentation", inventoryH.Documentation)
		r.Get("/api/servers/{id}/inventory/resources/{resource}/documentation", inventoryH.Documentation)
		r.Put("/api/servers/{id}/inventory/resources/{resource}/documentation", inventoryH.Documentation)
		r.Get("/api/servers/{id}/inventory/documentation/revisions", inventoryH.DocumentRevisions)
		r.Get("/api/servers/{id}/inventory/resources/{resource}/documentation/revisions", inventoryH.DocumentRevisions)
		r.With(nexusMW.CredentialRateLimit).Post("/api/servers/{id}/inventory/discover", inventoryH.Discover)
		r.With(nexusMW.CredentialRateLimit).Post("/api/auth/step-up", policyH.StepUp)
		r.With(nexusMW.CredentialRateLimit).Put("/api/server-groups/{gid}/policy", policyH.SetGroupPolicy)
		r.Get("/api/auth/permissions", policyH.Permissions)
		r.Get("/api/roles", policyH.Roles)
		r.Get("/api/grants", policyH.Grants)
		r.With(nexusMW.CredentialRateLimit).Post("/api/grants", policyH.AddGrant)
		r.With(nexusMW.CredentialRateLimit).Delete("/api/grants/{grantId}", policyH.DeleteGrant)
		r.Get("/api/server-groups", policyH.Groups)
		r.With(nexusMW.CredentialRateLimit).Post("/api/server-groups", policyH.CreateGroup)
		r.With(nexusMW.CredentialRateLimit).Put("/api/server-groups/{gid}/servers/{serverId}", policyH.Membership)
		r.With(nexusMW.CredentialRateLimit).Delete("/api/server-groups/{gid}/servers/{serverId}", policyH.Membership)
		r.With(nexusMW.CredentialRateLimit).Delete("/api/server-groups/{gid}", policyH.DeleteGroup)
		r.Get("/api/authorization/events", policyH.Events)
		r.Get("/api/audit/events", handlers.NewAuditHandler(db).List)
		r.Get("/api/audit/operations/{operationId}", handlers.NewAuditHandler(db).Inspect)
		r.Get("/api/auth/sessions", authH.Sessions)
		r.Delete("/api/auth/sessions/{sid}", authH.RevokeSession)
		r.Post("/api/auth/logout-all", authH.LogoutAll)
		r.With(nexusMW.CredentialRateLimit).Post("/api/auth/password", authH.ChangePassword)
		r.Get("/api/auth/audit", authH.AuditLog)
		r.Get("/api/auth/mfa/status", authH.MFAStatus)
		r.With(nexusMW.CredentialRateLimit).Post("/api/auth/mfa/setup", authH.MFASetup)
		r.With(nexusMW.CredentialRateLimit).Post("/api/auth/mfa/enable", authH.MFAEnable)
		r.With(nexusMW.CredentialRateLimit).Post("/api/auth/mfa/disable", authH.MFADisable)

		r.Post("/api/keys/generate", serversH.GenerateKey)
		r.Get("/api/servers", serversH.List)
		r.Post("/api/servers", serversH.Create)
		r.Get("/api/servers/{id}", serversH.Get)
		r.Delete("/api/servers/{id}", serversH.Delete)
		r.Post("/api/servers/{id}/test", serversH.TestConnection)
		r.Patch("/api/servers/{id}/tags", serversH.UpdateTags)

		r.Get("/api/servers/{id}/metrics", metricsH.Get)

		r.Get("/api/servers/{id}/containers", dockerH.ListContainers)
		r.Post("/api/servers/{id}/containers/{cid}/start", dockerH.Start)
		r.Post("/api/servers/{id}/containers/{cid}/stop", dockerH.Stop)
		r.Post("/api/servers/{id}/containers/{cid}/restart", dockerH.Restart)
		r.Delete("/api/servers/{id}/containers/{cid}", dockerH.Remove)
		r.Post("/api/servers/{id}/containers/{cid}/exec", execH.DbExec)

		r.Get("/api/servers/{id}/compose", composeH.Read)
		r.Put("/api/servers/{id}/compose", composeH.Write)
		r.Post("/api/servers/{id}/compose/up", composeH.Up)
		r.Post("/api/servers/{id}/compose/down", composeH.Down)

		r.Get("/api/servers/{id}/files", filesH.List)
		r.Get("/api/servers/{id}/files/preview", filesH.Preview)
		r.Get("/api/servers/{id}/files/download", filesH.Download)
		r.Post("/api/servers/{id}/files/upload", filesH.Upload)
		r.Delete("/api/servers/{id}/files", filesH.Delete)
		r.Post("/api/servers/{id}/files/mkdir", filesH.Mkdir)
		r.Put("/api/servers/{id}/files", filesH.Write)

		r.Get("/api/servers/{id}/proxy/detect", proxyH.Detect)
		r.Get("/api/servers/{id}/proxy", proxyH.List)
		r.Post("/api/servers/{id}/proxy", proxyH.Create)
		r.Delete("/api/servers/{id}/proxy/{ruleId}", proxyH.Delete)
		r.Put("/api/servers/{id}/proxy/{ruleId}", proxyH.Update)
		r.Post("/api/servers/{id}/proxy/{ruleId}/ssl", proxyH.EnableSSL)
		r.Get("/api/servers/{id}/proxy/{ruleId}/advanced", proxyH.AdvancedRule)
		r.With(nexusMW.AnsibleRateLimit).Post("/api/servers/{id}/proxy/advanced/preview", proxyH.ServeAdvanced)
		r.Post("/api/servers/{id}/proxy/advanced/apply", proxyH.ServeAdvanced)
		r.Post("/api/servers/{id}/proxy/{ruleId}/advanced/reconcile", proxyH.ReconcileAdvanced)

		r.Get("/api/services", svcH.List)
		r.Post("/api/services", svcH.Create)
		r.Put("/api/services/{id}", svcH.Update)
		r.Delete("/api/services/{id}", svcH.Delete)

		r.Get("/api/monitor/status", monH.Status)
		r.Get("/api/monitor/config", monH.GetConfig)
		r.Put("/api/monitor/config", monH.UpdateConfig)
		r.Post("/api/monitor/config/test", monH.TestTelegram)
		r.Get("/api/servers/{id}/monitor/containers", monH.ListMonitored)
		r.Post("/api/servers/{id}/monitor/containers", monH.AddMonitored)
		r.Delete("/api/servers/{id}/monitor/containers/{containerId}", monH.RemoveMonitored)
		r.Get("/api/servers/{id}/alerts", monH.GetServerAlerts)
		r.Put("/api/servers/{id}/alerts", monH.UpdateServerAlerts)

		r.Get("/api/templates", tplH.List)
		r.Post("/api/templates/custom", tplH.CreateCustom)
		r.Get("/api/templates/custom/{id}", tplH.GetCustom)
		r.Put("/api/templates/custom/{id}", tplH.UpdateCustom)
		r.Delete("/api/templates/custom/{id}", tplH.DeleteCustom)
		r.Get("/api/servers/{id}/apps", tplH.ListDeployed)
		r.Get("/api/servers/{id}/apps/registered", deliveryH.RegisteredApps)
		r.Get("/api/servers/{id}/apps/{appId}/delivery", deliveryH.Serve)
		r.Put("/api/servers/{id}/apps/{appId}/delivery", deliveryH.Serve)
		r.With(nexusMW.AnsibleRateLimit).Post("/api/servers/{id}/apps/{appId}/delivery/preflight", deliveryH.RecipePreflight)
		r.Put("/api/servers/{id}/apps/{appId}/delivery/pipeline", deliveryH.SavePipeline)
		r.Post("/api/servers/{id}/apps/{appId}/delivery/proposals", deliveryH.Serve)
		r.Post("/api/servers/{id}/apps/{appId}/delivery/proposals/{proposalId}/approve", deliveryH.Serve)
		r.Post("/api/servers/{id}/apps/{appId}/delivery/proposals/{proposalId}/deploy", deliveryH.Deploy)
		r.Post("/api/servers/{id}/apps/{appId}/delivery/proposals/{proposalId}/promote", deliveryH.FollowUp("promotion"))
		r.Post("/api/servers/{id}/apps/{appId}/delivery/proposals/{proposalId}/rollback", deliveryH.FollowUp("rollback"))
		r.Post("/api/servers/{id}/apps/deploy", tplH.Deploy)
		r.With(nexusMW.AnsibleRateLimit).Post("/api/servers/{id}/apps/deploy-preview", tplH.PreviewInstall)
		r.Get("/api/servers/{id}/apps/{appId}/config", tplH.ConfigHistory)
		r.With(nexusMW.AnsibleRateLimit).Post("/api/servers/{id}/apps/{appId}/config/preview", tplH.AppConfig)
		r.Post("/api/servers/{id}/apps/{appId}/config/apply", tplH.AppConfig)
		r.Post("/api/servers/{id}/apps/{appId}/config/reconcile", tplH.ReconcileConfig)
		r.Get("/api/servers/{id}/apps/{appId}/config/vault-grants", tplH.AppVaultGrants)
		r.With(nexusMW.AnsibleRateLimit).Post("/api/servers/{id}/apps/{appId}/config/vault-grants", tplH.AppVaultGrants)
		r.With(nexusMW.AnsibleRateLimit).Delete("/api/servers/{id}/apps/{appId}/config/vault-grants/{grantId}", tplH.AppVaultGrants)
		r.Delete("/api/servers/{id}/apps/{appId}", tplH.Remove)

		r.Get("/api/servers/{id}/cron", cronH.List)
		r.Post("/api/servers/{id}/cron", cronH.Add)
		r.Delete("/api/servers/{id}/cron", cronH.Delete)

		r.Get("/api/servers/{id}/tasks", tasksH.List)
		r.Post("/api/servers/{id}/tasks", tasksH.Create)
		r.Put("/api/servers/{id}/tasks/{tid}", tasksH.Update)
		r.Delete("/api/servers/{id}/tasks/{tid}", tasksH.Delete)
		r.Post("/api/servers/{id}/tasks/{tid}/run", tasksH.RunNow)
		r.Get("/api/servers/{id}/tasks/{tid}/runs", runsH.List)
		r.Get("/api/servers/{id}/tasks/{tid}/runs/{rid}", runsH.Read)
		r.Post("/api/servers/{id}/tasks/{tid}/runs/{rid}/inspect", runsH.Inspect)
		r.Post("/api/servers/{id}/tasks/{tid}/runs/{rid}/cancel", runsH.Cancel)
		r.Delete("/api/servers/{id}/tasks/{tid}/runs/{rid}/artifacts", runsH.Release)

		r.Get("/api/servers/{id}/firewall", fwH.Status)
		r.Post("/api/servers/{id}/firewall/enable", fwH.Enable)
		r.Post("/api/servers/{id}/firewall/disable", fwH.Disable)
		r.Post("/api/servers/{id}/firewall/rules", fwH.AddRule)
		r.Delete("/api/servers/{id}/firewall/rules/{n}", fwH.DeleteRule)

		r.Get("/ws/terminal/{id}", termH.Handle)
		r.Get("/ws/logs/{id}/{cid}", logsH.Handle)
		r.Get("/ws/metrics/{id}", metricsH.Stream)
	})

	if h := static.DefaultHandler(cfg.StaticDir); h != nil {
		r.Handle("/*", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				json.NewEncoder(w).Encode(map[string]string{"error": "Not found.", "code": "not_found", "request_id": w.Header().Get("X-Request-ID")})
				return
			}
			h.ServeHTTP(w, r)
		}))
	}
	return r
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && httpx.SameOrigin(r) {
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
