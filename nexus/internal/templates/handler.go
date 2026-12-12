package templates

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"gorm.io/gorm"
)

type Handler struct {
	db           *gorm.DB
	encKey       []byte
	pool         *nexusssh.Pool
	managedVault bool
	vaultClient  appVaultReader
	sessions     *auth.Service
}

func NewHandler(db *gorm.DB, encKey []byte, pool *nexusssh.Pool, managedVault bool) *Handler {
	return &Handler{db: db, encKey: encKey, pool: pool, managedVault: managedVault}
}

func isVaultRecipe(template AppTemplate) bool {
	return template.ID == "vault" && template.BuiltIn
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	result := Catalog()
	if h.managedVault {
		result = slices.DeleteFunc(result, isVaultRecipe)
	}
	var custom []models.CustomTemplate
	if err := h.db.Find(&custom).Error; err != nil {
		writeErr(w, "Template catalog unavailable.", 503)
		return
	}
	for _, row := range custom {
		template, err := h.openCustom(row)
		if err != nil {
			writeErr(w, "Template definition unavailable.", 503)
			return
		}
		template.Compose = ""
		template.PostDeploy = ""
		for i := range template.Vars {
			template.Vars[i].StoredDefault = template.Vars[i].Default != ""
			template.Vars[i].Default = ""
		}
		result = append(result, template)
	}
	writeJSON(w, result, http.StatusOK)
}

func (h *Handler) openCustom(row models.CustomTemplate) (AppTemplate, error) {
	value, err := nexuscrypto.DecryptTemplateDefinition(h.encKey, row.ID, row.DefinitionEnc)
	if err != nil {
		return AppTemplate{}, fmt.Errorf("protected template unavailable")
	}
	var vars []TemplateVar
	if value.VarsJSON != "" && json.Unmarshal([]byte(value.VarsJSON), &vars) != nil {
		return AppTemplate{}, fmt.Errorf("invalid protected variables")
	}
	return AppTemplate{ID: row.ID, Name: row.Name, Icon: row.Icon, Category: row.Category, Description: row.Description, DocURL: row.DocURL, Vars: vars, PostDeploy: value.PostDeploy, Compose: value.Compose}, nil
}
func (h *Handler) GetCustom(w http.ResponseWriter, r *http.Request) {
	var row models.CustomTemplate
	if err := h.db.First(&row, "id=?", chi.URLParam(r, "id")).Error; err != nil {
		writeErr(w, "Template not found.", 404)
		return
	}
	template, err := h.openCustom(row)
	if err != nil {
		writeErr(w, "Protected template unavailable.", 503)
		return
	}
	writeJSON(w, map[string]any{"id": template.ID, "name": template.Name, "icon": template.Icon, "category": template.Category, "description": template.Description, "docUrl": template.DocURL, "vars": template.Vars, "compose": template.Compose, "postDeploy": template.PostDeploy, "builtIn": false}, 200)
}

func (h *Handler) ListDeployed(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	var apps []models.DeployedApp
	h.db.Where("server_id = ?", serverID).Order("deployed_at desc").Find(&apps)
	if len(apps) == 0 {
		writeJSON(w, []models.DeployedApp{}, http.StatusOK)
		return
	}

	if run, err := h.sshRun(r.Context(), serverID); err == nil {
		if out, _ := run(`docker ps -a --format '{{.Names}} {{.State}}' 2>/dev/null`); out != "" {
			type ctr struct{ running bool }
			ctrs := make(map[string]ctr)
			for _, line := range strings.Split(out, "\n") {
				parts := strings.Fields(line)
				if len(parts) == 2 {
					ctrs[parts[0]] = ctr{running: parts[1] == "running"}
				}
			}
			var keep []models.DeployedApp
			for i := range apps {
				var matched *ctr
				for name, c := range ctrs {
					if name == apps[i].Name || strings.HasPrefix(name, apps[i].Name+"-") {
						cp := c
						matched = &cp
						break
					}
				}
				if matched == nil {
					apps[i].Status = "unknown"
					keep = append(keep, apps[i])
					continue
				}
				newStatus := "stopped"
				if matched.running {
					newStatus = "running"
				}
				if apps[i].Status != newStatus {
					apps[i].Status = newStatus
					h.db.Model(&apps[i]).Where("status <> 'removing'").Update("status", newStatus)
				}
				keep = append(keep, apps[i])
			}
			apps = keep
		}
	}

	if apps == nil {
		apps = []models.DeployedApp{}
	}
	writeJSON(w, apps, http.StatusOK)
}

func (h *Handler) Deploy(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	body, tpl, ok := h.readInstall(w, r)
	if !ok {
		return
	}
	access, _ := auth.FromContext(r.Context())
	advanced := body.Service != "" || body.Overrides != "" || body.Review != ""
	compose := ""
	var snapshot any = body.Variables
	if advanced {
		if !h.advancedAllowed(access, serverID) {
			writeErr(w, "Advanced installation requires Compose write access.", 403)
			return
		}
		if isVaultRecipe(tpl) {
			writeErr(w, "Use the standard Vault setup.", 400)
			return
		}
		recipe, err := buildAdvancedRecipe(tpl.Compose, body.Service, body.Overrides, body.Variables)
		if err != nil {
			writeErr(w, err.Error(), 400)
			return
		}
		if !h.validInstallReview(access.Session.ID, serverID, body, recipe, time.Now()) {
			writeErr(w, "Preview the current configuration before deploying.", http.StatusConflict)
			return
		}
		compose = recipe.Compose
		snapshot = installSnapshot{Version: 1, Variables: body.Variables, Service: body.Service, Overrides: body.Overrides, Compose: compose}
	} else {
		compose = renderCompose(tpl.Compose, body.Variables)
	}

	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		writeErr(w, "Could not allocate deployment identity.", 503)
		return
	}
	appID := hex.EncodeToString(id)
	varsJSON, err := json.Marshal(snapshot)
	if err != nil {
		writeErr(w, "Invalid deployment variables.", 400)
		return
	}
	encryptedVars, err := nexuscrypto.EncryptDeploymentVariables(h.encKey, appID, serverID, varsJSON)
	clear(varsJSON)
	if err != nil {
		writeErr(w, "Deployment encryption unavailable.", 503)
		return
	}

	send, err := h.sshInput(r.Context(), serverID)
	if err != nil {
		if advanced {
			writeErr(w, "Could not connect to the deployment host.", http.StatusBadGateway)
			return
		}
		writeErr(w, err.Error(), http.StatusBadGateway)
		return
	}

	run := func(command string) (string, error) { return send(command, "") }

	if advanced {
		if !h.advancedAllowed(access, serverID) {
			writeErr(w, "Deployment access changed.", 403)
			return
		}
		if _, err := send(reviewedCompose(body.AppName)+" -f - config --quiet >/dev/null 2>&1", compose); err != nil {
			writeErr(w, "Docker Compose could not validate the reviewed configuration.", 400)
			return
		}
		if !unusedComposeProject(run, body.AppName) {
			writeErr(w, "Could not confirm an unused Compose project name.", http.StatusConflict)
			return
		}
		if !h.advancedAllowed(access, serverID) {
			writeErr(w, "Deployment access changed.", 403)
			return
		}
	} else if out, err := run(`PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin" which docker 2>/dev/null || command -v docker 2>/dev/null`); err != nil || out == "" {
		writeErr(w,
			"Docker is not installed on this server.\n\nInstall it with:\n  apt install docker.io\nor:\n  snap install docker\n\nThen restart the Docker service:\n  systemctl start docker",
			http.StatusBadRequest)
		return
	}

	deployPath := fmt.Sprintf("/opt/nexus-apps/%s", body.AppName)
	if _, err := run("umask 077; mkdir -p /opt/nexus-apps && mkdir -- " + shellQuote(deployPath)); err != nil {
		writeErr(w, "App directory could not be reserved; existing files were retained.", http.StatusConflict)
		return
	}
	app := models.DeployedApp{
		ID: appID, ServerID: serverID, TemplateID: body.TemplateID, Name: body.AppName,
		ComposePath: deployPath, VarsEnc: encryptedVars, Status: "preparing", DeployedAt: time.Now(),
	}
	if advanced {
		if err := h.db.Create(&app).Error; err != nil {
			writeErr(w, "Could not register the deployment.", 500)
			return
		}
	}
	if _, err := send("umask 077; cat > "+shellQuote(deployPath+"/docker-compose.yml"), compose); err != nil {
		if advanced {
			h.db.Model(&app).Update("status", "unknown")
		}
		writeErr(w, "write compose failed", http.StatusBadGateway)
		return
	}

	command := deploymentCommand(deployPath, "up -d")
	stdin := ""
	if advanced {
		if !h.advancedAllowed(access, serverID) {
			h.db.Model(&app).Update("status", "failed")
			writeErr(w, "Deployment access changed.", 403)
			return
		}
		command = reviewedCompose(body.AppName) + " --project-directory " + shellQuote(deployPath) + " -f - up -d --no-build >/dev/null 2>&1"
		stdin = compose
	}
	output, deployErr := send(command, stdin)
	app.Status = "running"

	if errors.Is(deployErr, nexusssh.ErrRemoteUnknown) {
		app.Status = "unknown"
	} else if deployErr != nil {
		app.Status = "failed"
	}
	if advanced {
		if err := h.db.Model(&app).Update("status", app.Status).Error; err != nil {
			writeErr(w, "Could not store deployment status.", 500)
			return
		}
		audit.MarkResource(r.Context(), "application", app.ID)
		if deployErr != nil {
			writeErr(w, "Deployment could not be confirmed. Inspect the saved application before retrying.", http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]any{"app": app, "output": "Compose accepted the reviewed deployment."}, http.StatusCreated)
		return
	}
	if err := h.db.Create(&app).Error; err != nil {
		writeErr(w, "Could not store deployment status.", 500)
		return
	}

	audit.MarkResource(r.Context(), "application", app.ID)
	w.Header().Set("Content-Type", "application/json")
	if deployErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": deployErr.Error(), "output": output, "app": app})
		return
	}
	writeJSON(w, map[string]any{
		"app":        app,
		"output":     output,
		"postDeploy": renderCompose(tpl.PostDeploy, body.Variables),
	}, http.StatusCreated)
}

func (h *Handler) Remove(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	appID := chi.URLParam(r, "appId")
	var app models.DeployedApp
	if err := h.db.First(&app, "id = ? AND server_id = ?", appID, serverID).Error; err != nil {
		writeErr(w, "app not found", http.StatusNotFound)
		return
	}
	var connected int64
	if err := h.db.Model(&models.ManagedVaultConnection{}).
		Where("server_id=? AND compose_app_id=? AND removed_at IS NULL", serverID, appID).Count(&connected).Error; err != nil {
		writeErr(w, "Could not check the app's Vault connection.", 503)
		return
	}
	if connected > 0 {
		writeErr(w, "Revoke and clean up the app's Vault connection before removing it.", 409)
		return
	}
	reservation := h.db.Model(&models.DeployedApp{}).
		Where("id=? AND status <> 'removing' AND NOT EXISTS (SELECT 1 FROM app_config_revisions WHERE app_id=? AND state='pending')", app.ID, app.ID).
		Where("NOT EXISTS (SELECT 1 FROM managed_vault_connections WHERE server_id=? AND compose_app_id=? AND removed_at IS NULL)", serverID, app.ID).
		Update("status", "removing")
	if reservation.Error != nil || reservation.RowsAffected != 1 {
		writeErr(w, "Reconcile the unfinished configuration change before removing this app.", 409)
		return
	}
	defer h.db.Model(&models.DeployedApp{}).Where("id=? AND status='removing'", app.ID).Update("status", "unknown")
	if row, err := h.activeConfig(app.ID); err == nil {
		snapshot, err := h.openConfig(row)
		if err != nil || h.runConfig(r.Context(), app, "stop", configWorkerInput{Revision: recipeDigest(snapshot.Recipe)}, nil, nil) != nil {
			writeErr(w, "App shutdown failed; files, volumes and the stored record were retained.", 502)
			return
		}
		if h.deleteAppRecord(app) != nil {
			writeErr(w, "App stopped, but the stored record could not be removed.", 500)
			return
		}
		writeJSON(w, map[string]string{"output": "Compose stopped the managed deployment."}, 200)
		return
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		writeErr(w, "Could not read the app configuration.", 503)
		return
	}
	snapshot, readable := h.savedInstall(app)
	if !readable {
		writeErr(w, "Could not read the app's saved installation.", 503)
		return
	}
	send, err := h.sshInput(r.Context(), serverID)
	if err != nil {
		writeErr(w, err.Error(), http.StatusBadGateway)
		return
	}
	var output string
	if snapshot.Version == 1 {
		if !managedAppDirectory(app.ComposePath) || path.Base(app.ComposePath) != app.Name {
			writeErr(w, "Could not confirm the app's deployment directory.", 409)
			return
		}
		command := reviewedCompose(app.Name) + " --project-directory " + shellQuote(app.ComposePath) + " -f - down >/dev/null 2>&1"
		_, err = send(lockedAppCommand(app.ComposePath, command), snapshot.Compose)
		output = "Compose stopped the reviewed deployment."
	} else {
		output, err = stopDeployment(func(command string) (string, error) { return send(command, "") }, app.ComposePath)
	}
	if err != nil {
		writeErr(w, "App shutdown failed; files, volumes and the stored record were retained.", 502)
		return
	}
	if err := h.deleteAppRecord(app); err != nil {
		writeErr(w, "App stopped, but the stored record could not be removed.", 500)
		return
	}

	writeJSON(w, map[string]string{"output": output}, http.StatusOK)
}

func (h *Handler) deleteAppRecord(app models.DeployedApp) error {
	return h.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("app_id=?", app.ID).Delete(&configRevision{}).Error; err != nil {
			return err
		}
		if err := tx.Where("app_id=?", app.ID).Delete(&appSecretGrant{}).Error; err != nil {
			return err
		}
		return tx.Delete(&app).Error
	})
}

func (h *Handler) savedInstall(app models.DeployedApp) (installSnapshot, bool) {
	var snapshot installSnapshot
	if app.VarsEnc == "" {
		return snapshot, true
	}
	data, err := nexuscrypto.DecryptDeploymentVariables(h.encKey, app.ID, app.ServerID, app.VarsEnc)
	if err != nil {
		return snapshot, false
	}
	defer clear(data)
	// Older installs stored a map of string variables, with no recipe envelope.
	var legacy map[string]string
	if json.Unmarshal(data, &legacy) == nil {
		return snapshot, true
	}
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, false
	}
	return snapshot, snapshot.Version == 1 && snapshot.Compose != ""
}

func (h *Handler) CreateCustom(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string        `json:"name"`
		Icon        string        `json:"icon"`
		Category    string        `json:"category"`
		Description string        `json:"description"`
		DocURL      string        `json:"docUrl"`
		PostDeploy  string        `json:"postDeploy"`
		Vars        []TemplateVar `json:"vars"`
		Compose     string        `json:"compose"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" || body.Compose == "" {
		writeErr(w, "name and compose are required", http.StatusBadRequest)
		return
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		writeErr(w, "Template identity unavailable.", 503)
		return
	}
	varsJSON, _ := json.Marshal(body.Vars)
	encrypted, err := nexuscrypto.EncryptTemplateDefinition(h.encKey, hex.EncodeToString(id), nexuscrypto.TemplateDefinition{Compose: body.Compose, VarsJSON: string(varsJSON), PostDeploy: body.PostDeploy})
	clear(varsJSON)
	if err != nil {
		writeErr(w, "Template encryption unavailable.", 503)
		return
	}
	tpl := models.CustomTemplate{ID: hex.EncodeToString(id), Name: body.Name, Icon: body.Icon, Category: body.Category, Description: body.Description, DocURL: body.DocURL, DefinitionEnc: encrypted, CreatedAt: time.Now()}

	if err := h.db.Create(&tpl).Error; err != nil {
		writeErr(w, "Could not create template.", 503)
		return
	}
	audit.MarkResource(r.Context(), "template", tpl.ID)
	writeJSON(w, tpl, http.StatusCreated)
}

func (h *Handler) UpdateCustom(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var tpl models.CustomTemplate
	if err := h.db.First(&tpl, "id = ?", id).Error; err != nil {
		writeErr(w, "not found", http.StatusNotFound)
		return
	}
	var body struct {
		Name        string        `json:"name"`
		Icon        string        `json:"icon"`
		Category    string        `json:"category"`
		Description string        `json:"description"`
		DocURL      string        `json:"docUrl"`
		PostDeploy  string        `json:"postDeploy"`
		Vars        []TemplateVar `json:"vars"`
		Compose     string        `json:"compose"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" || body.Compose == "" {
		writeErr(w, "Name and compose are required.", 400)
		return
	}
	varsJSON, _ := json.Marshal(body.Vars)
	encrypted, err := nexuscrypto.EncryptTemplateDefinition(h.encKey, tpl.ID, nexuscrypto.TemplateDefinition{Compose: body.Compose, VarsJSON: string(varsJSON), PostDeploy: body.PostDeploy})
	clear(varsJSON)
	if err != nil {
		writeErr(w, "Template encryption unavailable.", 503)
		return
	}
	if err := h.db.Model(&tpl).Updates(map[string]any{
		"name": body.Name, "icon": body.Icon, "category": body.Category,
		"description": body.Description, "doc_url": body.DocURL,
		"definition_enc": encrypted,
	}).Error; err != nil {
		writeErr(w, "Could not update template.", 503)
		return
	}
	if err := h.db.First(&tpl, "id=?", id).Error; err != nil {
		writeErr(w, "Could not reload template.", 503)
		return
	}
	writeJSON(w, tpl, 200)
}

func (h *Handler) DeleteCustom(w http.ResponseWriter, r *http.Request) {
	if err := h.db.Delete(&models.CustomTemplate{}, "id = ?", chi.URLParam(r, "id")).Error; err != nil {
		writeErr(w, "Could not delete template.", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) resolveTemplate(id string) (AppTemplate, error) {
	if tpl, ok := CatalogMap()[id]; ok {
		return tpl, nil
	}
	var c models.CustomTemplate
	if err := h.db.First(&c, "id = ?", id).Error; err != nil {
		return AppTemplate{}, fmt.Errorf("not found")
	}
	return h.openCustom(c)
}

func (h *Handler) sshRun(ctx context.Context, serverID string) (func(string) (string, error), error) {
	send, err := h.sshInput(ctx, serverID)
	if err != nil {
		return nil, err
	}
	return func(command string) (string, error) { return send(command, "") }, nil
}
func (h *Handler) sshInput(ctx context.Context, serverID string) (func(string, string) (string, error), error) {
	var server models.Server
	if err := h.db.First(&server, "id = ?", serverID).Error; err != nil {
		return nil, fmt.Errorf("server not found")
	}
	privKey, err := nexuscrypto.Decrypt(h.encKey, server.PrivateKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("key decrypt failed")
	}
	client, err := h.pool.GetContext(ctx, nexusssh.ServerConfig{
		ID: server.ID, Host: server.Host, Port: server.Port,
		User: server.Username, PrivKey: privKey,
	})
	if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	return func(cmd, input string) (string, error) {
		out, err := nexusssh.Run(ctx, client, cmd, strings.NewReader(input), nexusssh.CommandTimeout)
		return strings.TrimSpace(out), err
	}, nil
}

func renderCompose(tpl string, vars map[string]string) string {
	result := tpl
	for k, v := range vars {
		result = strings.ReplaceAll(result, "${"+k+"}", v)
	}
	return result
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteRune(c)
		} else if c == ' ' || c == '_' {
			b.WriteRune('-')
		}
	}
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func writeJSON(w http.ResponseWriter, v any, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, msg string, status int) {
	writeJSON(w, map[string]string{"error": msg}, status)
}

var appNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func stopDeployment(run func(string) (string, error), directory string) (string, error) {
	if !managedAppDirectory(directory) {
		return "", fmt.Errorf("invalid managed app directory")
	}
	// Keep named volumes, bind-mounted data and the Compose recipe for recovery.
	return run(lockedAppCommand(directory, deploymentCommand(directory, "down")))
}

func lockedAppCommand(directory, command string) string {
	return "if command -v flock >/dev/null 2>&1; then flock -n -- " + shellQuote(directory) +
		" sh -c " + shellQuote(command) + "; else " + command + "; fi"
}

func managedAppDirectory(directory string) bool {
	return path.Clean(directory) == directory && path.Dir(directory) == "/opt/nexus-apps" && appNameRe.MatchString(path.Base(directory))
}

func reviewedCompose(project string) string {
	return "docker --host unix:///var/run/docker.sock compose --env-file /dev/null --project-name " + shellQuote(project)
}

func unusedComposeProject(run func(string) (string, error), project string) bool {
	label := " --filter " + shellQuote("label=com.docker.compose.project="+project)
	name := " --filter " + shellQuote("name=^"+project+"_")
	for _, list := range []string{"ps -aq" + label, "network ls -q" + label, "volume ls -q" + label, "network ls -q" + name, "volume ls -q" + name} {
		if out, err := run("docker --host unix:///var/run/docker.sock " + list); err != nil || out != "" {
			return false
		}
	}
	return true
}

func deploymentCommand(directory, action string) string {
	// Select the installed adapter before executing a mutation. Never retry a
	// failed v2 mutation through v1, or run a fallback outside the app directory.
	return "cd " + shellQuote(directory) + ` && { export PATH="$PATH:/usr/local/bin:/usr/bin:/bin"; if docker compose version >/dev/null 2>&1; then docker compose ` + action + ` 2>&1; elif command -v docker-compose >/dev/null 2>&1; then docker-compose ` + action + ` 2>&1; else exit 127; fi; }`
}
