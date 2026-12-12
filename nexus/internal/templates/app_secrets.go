package templates

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
	"gorm.io/gorm"
)

var errAppSecret = errors.New("choose an available saved value or a grant for this app")

type secretSource struct {
	Grant  string `json:"grant,omitempty"`
	Stored string `json:"stored,omitempty"`
}

type serviceSecrets map[string]map[string]secretSource

type appSecretGrant struct {
	ID        string     `json:"id"`
	AppID     string     `json:"-"`
	VaultID   string     `json:"-"`
	Path      string     `json:"path"`
	Field     string     `json:"field"`
	Version   int        `json:"version"`
	CreatedAt time.Time  `json:"createdAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
}

type appVaultReader interface {
	VaultKV(context.Context, toolruntime.VaultKVRequest) (vault.KVResult, error)
}

func (appSecretGrant) TableName() string { return "app_secret_grants" }

func (h *Handler) ConfigureVault(client *toolruntime.Client, sessions *auth.Service) {
	h.sessions = sessions
	if client != nil {
		h.vaultClient = client
	}
}

func (h *Handler) appVaultID() string {
	if !h.managedVault || h.vaultClient == nil || !features.Enabled(h.db, features.Vault, false) {
		return ""
	}
	var setups []models.ManagedVaultSetup
	if h.db.Select("id").Where("confirmed_at IS NOT NULL").Limit(2).Find(&setups).Error != nil || len(setups) != 1 {
		return ""
	}
	return setups[0].ID
}

func (h *Handler) canGrantAppVault(access *auth.Access) bool {
	if !access.AuthorizedNow() || h.sessions == nil ||
		!authorization.New(h.db).All(access.User.ID, "", "settings.manage", "integrations.manage", "secrets.reveal") {
		return false
	}
	var owner auth.State
	return h.db.First(&owner, "id=1").Error == nil && owner.Mode == "owner" && owner.OwnerUserID == access.User.ID
}

func (h *Handler) AppVaultGrants(w http.ResponseWriter, r *http.Request) {
	app, access, ok := h.configApp(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		rows := []appSecretGrant{}
		if err := h.db.Where("app_id=? AND vault_id=? AND revoked_at IS NULL", app.ID, h.appVaultID()).Limit(64).Order("created_at DESC").Find(&rows).Error; err != nil ||
			!h.configAllowed(access, app.ServerID, false) {
			writeErr(w, "App grants are unavailable.", 503)
			return
		}
		writeJSON(w, rows, 200)
		return
	}
	var input struct {
		Path     string `json:"path"`
		Field    string `json:"field"`
		Version  int    `json:"version"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input); err != nil ||
		!h.canGrantAppVault(access) || len(input.Password) > 1024 || h.sessions.RequirePassword(access, input.Password) != nil {
		writeErr(w, "The installation owner's current password is required.", 403)
		return
	}
	audit.MarkResource(r.Context(), "application", app.ID)
	if r.Method == http.MethodDelete {
		result := h.db.Model(&appSecretGrant{}).Where("id=? AND app_id=? AND revoked_at IS NULL", chi.URLParam(r, "grantId"), app.ID).Update("revoked_at", time.Now().UTC())
		if result.Error != nil || result.RowsAffected != 1 {
			writeErr(w, "The grant is unavailable.", 404)
			return
		}
		w.WriteHeader(204)
		return
	}
	if !envName.MatchString(input.Field) || input.Version < 1 || vault.ValidateManagedKV("read", input.Path, &input.Version, nil) != nil {
		writeErr(w, "Enter a Vault path, field and exact version.", 400)
		return
	}
	row := appSecretGrant{AppID: app.ID, VaultID: h.appVaultID(), Path: input.Path, Field: input.Field, Version: input.Version, CreatedAt: time.Now().UTC()}
	id, err := audit.NewID()
	row.ID = id
	if err != nil || row.VaultID == "" || h.db.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&appSecretGrant{}).Where("app_id=? AND revoked_at IS NULL", app.ID).Count(&count).Error; err != nil || count >= 64 {
			return errAppSecret
		}
		return tx.Create(&row).Error
	}) != nil {
		writeErr(w, "The grant could not be saved.", 409)
		return
	}
	writeJSON(w, row, 201)
}

func (h *Handler) savedSecretNames(access *auth.Access, app models.DeployedApp) []string {
	names := []string{}
	if !authorization.New(h.db).Check(access.User.ID, "templates.read", "") {
		return names
	}
	template, err := h.resolveTemplate(app.TemplateID)
	if err != nil {
		return names
	}
	for _, variable := range template.Vars {
		if variable.Type == VarPassword {
			names = append(names, variable.Name)
		}
	}
	slices.Sort(names)
	return names
}

func (h *Handler) savedConfigVariable(app models.DeployedApp, name string) (string, error) {
	data, err := nexuscrypto.DecryptDeploymentVariables(h.encKey, app.ID, app.ServerID, app.VarsEnc)
	if err != nil {
		return "", errAppSecret
	}
	defer clear(data)
	var legacy map[string]string
	if json.Unmarshal(data, &legacy) == nil {
		return boundedSecret(legacy[name])
	}
	var saved installSnapshot
	if json.Unmarshal(data, &saved) != nil || saved.Version != 1 {
		return "", errAppSecret
	}
	return boundedSecret(saved.Variables[name])
}

func boundedSecret(value string) (string, error) {
	if value == "" || len(value) > 4096 || strings.ContainsRune(value, 0) {
		return "", errAppSecret
	}
	return value, nil
}

func (h *Handler) appGrant(appID, id string) (appSecretGrant, error) {
	var grant appSecretGrant
	vaultID := h.appVaultID()
	if vaultID == "" || h.db.Where("app_id=? AND id=? AND vault_id=? AND revoked_at IS NULL", appID, id, vaultID).First(&grant).Error != nil {
		return grant, errAppSecret
	}
	return grant, nil
}

func (h *Handler) appSecretsAllowed(access *auth.Access, app models.DeployedApp, bindings map[string]secretSource) error {
	if len(bindings) > 16 {
		return errAppSecret
	}
	stored := h.savedSecretNames(access, app)
	for alias, source := range bindings {
		if !composeName.MatchString(alias) || (source.Grant == "") == (source.Stored == "") {
			return errAppSecret
		}
		if source.Grant != "" {
			if _, err := h.appGrant(app.ID, source.Grant); err != nil {
				return err
			}
		} else if !slices.Contains(stored, source.Stored) {
			return errAppSecret
		} else if _, err := h.savedConfigVariable(app, source.Stored); err != nil {
			return err
		}
	}
	return nil
}

func secretFile(app models.DeployedApp, service, alias string, source secretSource) string {
	data, _ := json.Marshal([]any{app.ID, service, alias, source})
	return strings.TrimPrefix(recipeDigest(data), "sha256:")
}

func addSecretFiles(recipe map[string]any, app models.DeployedApp, bindings serviceSecrets) {
	definitions := map[string]any{}
	for name, service := range serviceMap(recipe) {
		mounts := []map[string]string{}
		aliases := make([]string, 0, len(bindings[name]))
		for alias := range bindings[name] {
			aliases = append(aliases, alias)
		}
		slices.Sort(aliases)
		for _, alias := range aliases {
			file := secretFile(app, name, alias, bindings[name][alias])
			key := "nexus_" + file
			definitions[key] = map[string]string{"file": app.ComposePath + "/.nexus-secrets/" + file}
			mounts = append(mounts, map[string]string{"source": key, "target": alias})
		}
		if len(mounts) > 0 {
			service.(map[string]any)["secrets"] = mounts
		}
	}
	if len(definitions) > 0 {
		recipe["secrets"] = definitions
	}
}

func (h *Handler) resolveAppSecrets(ctx context.Context, access *auth.Access, app models.DeployedApp, service string, bindings map[string]secretSource) (map[string][]byte, error) {
	if err := h.appSecretsAllowed(access, app, bindings); err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for alias, source := range bindings {
		var value string
		var err error
		if source.Grant != "" {
			value, err = h.readAppGrant(ctx, app.ID, source.Grant)
		} else {
			value, err = h.savedConfigVariable(app, source.Stored)
		}
		if err != nil {
			for _, data := range files {
				clear(data)
			}
			return nil, err
		}
		files[secretFile(app, service, alias, source)] = []byte(value)
	}
	return files, nil
}

func (h *Handler) readAppGrant(ctx context.Context, app, id string) (string, error) {
	grant, err := h.appGrant(app, id)
	if err != nil {
		return "", err
	}
	value, err := h.vaultClient.VaultKV(ctx, toolruntime.VaultKVRequest{
		Protocol: toolruntime.Protocol, Action: "read", Path: grant.Path, Version: &grant.Version,
	})
	defer clear(value.Data)
	current, check := h.appGrant(app, id)
	if err != nil || check != nil || current.VaultID != grant.VaultID ||
		value.Metadata == nil || value.Metadata.Version != grant.Version {
		return "", errAppSecret
	}
	var fields map[string]json.RawMessage
	var literal string
	if json.Unmarshal(value.Data, &fields) != nil || json.Unmarshal(fields[grant.Field], &literal) != nil {
		return "", errAppSecret
	}
	return boundedSecret(literal)
}
