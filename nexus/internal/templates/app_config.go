package templates

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/composerelease"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"gorm.io/gorm"
)

type configRevision struct {
	ID          string    `json:"id"`
	AppID       string    `json:"-"`
	ServerID    string    `json:"-"`
	Service     string    `json:"service"`
	State       string    `json:"state"`
	SnapshotEnc string    `json:"-"`
	CreatedAt   time.Time `json:"createdAt"`
	CreatedBy   string    `json:"-"`
}

func (configRevision) TableName() string { return "app_config_revisions" }

type configReceipt struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

type configContainer struct {
	ID    string `json:"id"`
	Image string `json:"image"`
}

type hostConfig struct {
	Recipe         []byte                     `json:"recipe"`
	Override       string                     `json:"override"`
	ImageOverrides []string                   `json:"imageOverrides"`
	Services       map[string]configContainer `json:"services"`
	Receipt        configReceipt              `json:"receipt"`
	Matches        bool                       `json:"matches"`
}

type configInput struct {
	Service   string                   `json:"service"`
	Overrides string                   `json:"overrides"`
	Rollback  string                   `json:"rollback,omitempty"`
	Bindings  *map[string]secretSource `json:"bindings,omitempty"`
	Review    string                   `json:"review,omitempty"`
}

type configSnapshot struct {
	App              string
	Recipe           []byte
	Previous         []byte
	Image            string
	PreviousImage    string
	PreviousID       string
	Bindings         serviceSecrets
	PreviousBindings serviceSecrets
}

type configWorkerInput struct {
	Directory string            `json:"directory"`
	Service   string            `json:"service,omitempty"`
	Revision  string            `json:"revision,omitempty"`
	Override  string            `json:"override,omitempty"`
	Container string            `json:"container,omitempty"`
	Candidate []byte            `json:"candidate,omitempty"`
	Image     string            `json:"image,omitempty"`
	Operation string            `json:"operation,omitempty"`
	Secrets   map[string][]byte `json:"secrets,omitempty"`
}

func (h *Handler) configAllowed(access *auth.Access, server string, rollback bool) bool {
	if !access.AuthorizedNow() || len(h.encKey) != 32 {
		return false
	}
	grants := authorization.New(h.db)
	protected, err := grants.Protected(server)
	return err == nil && (!protected || access.RecentMFA()) &&
		grants.All(access.User.ID, server, "deployments.read", "deployments.execute", "compose.write", "secrets.use") &&
		(!rollback || grants.Check(access.User.ID, "deployments.rollback", server))
}

func (h *Handler) configApp(w http.ResponseWriter, r *http.Request) (models.DeployedApp, *auth.Access, bool) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	var app models.DeployedApp
	server, id := chi.URLParam(r, "id"), chi.URLParam(r, "appId")
	if !h.configAllowed(access, server, false) {
		writeErr(w, "App configuration access is required.", 403)
		return app, access, false
	}
	if err := h.db.First(&app, "id=? AND server_id=?", id, server).Error; err != nil {
		writeErr(w, "App not found.", 404)
		return app, access, false
	}
	if !composerelease.ValidDirectory(app.ComposePath) || app.ComposePath != "/opt/nexus-apps/"+app.Name || app.TemplateID == "vault" {
		writeErr(w, "This app does not have an editable managed recipe.", 409)
		return app, access, false
	}
	return app, access, true
}

func (h *Handler) runConfig(ctx context.Context, app models.DeployedApp, mode string, input configWorkerInput, output any, allowed func() bool) error {
	var host models.Server
	if h.db.WithContext(ctx).First(&host, "id=?", app.ServerID).Error != nil || host.Username != "root" {
		return errors.New("root SSH is required")
	}
	key, err := nexuscrypto.Decrypt(h.encKey, host.PrivateKeyEnc)
	if err != nil {
		return err
	}
	defer clear(key)
	client, err := nexusssh.DialPinned(ctx, nexusssh.ServerConfig{
		ID: host.ID, Host: host.Host, Port: host.Port, User: host.Username, PrivKey: key,
	}, host.KnownHostKey)
	if err != nil {
		return err
	}
	defer client.Close()
	if allowed != nil && !allowed() {
		return authorization.ErrDenied
	}
	input.Directory = app.ComposePath
	encoded, err := json.Marshal(input)
	if err != nil {
		return err
	}
	defer clear(encoded)
	timeout := 15 * time.Second
	if mode != "inspect" {
		timeout = 4 * time.Minute
	}
	raw, err := nexusssh.Run(ctx, client, composerelease.ConfigCommand(mode), bytes.NewReader(encoded), timeout)
	if err != nil || output == nil {
		return err
	}
	return json.Unmarshal([]byte(raw), output)
}

func (h *Handler) openConfig(row configRevision) (configSnapshot, error) {
	var snapshot configSnapshot
	data, err := nexuscrypto.DecryptDeploymentVariables(h.encKey, row.ID, row.ServerID, row.SnapshotEnc)
	if err != nil {
		return snapshot, err
	}
	defer clear(data)
	if err := json.Unmarshal(data, &snapshot); err != nil || snapshot.App != row.AppID {
		return configSnapshot{}, errors.New("invalid app revision")
	}
	return snapshot, nil
}

func (h *Handler) configHistory(app string) ([]configRevision, error) {
	rows := []configRevision{}
	err := h.db.Where("app_id=?", app).Order("created_at DESC, id DESC").Limit(40).Find(&rows).Error
	return rows, err
}

func (h *Handler) ConfigHistory(w http.ResponseWriter, r *http.Request) {
	app, access, ok := h.configApp(w, r)
	if !ok {
		return
	}
	var observed hostConfig
	if h.runConfig(r.Context(), app, "inspect", configWorkerInput{}, &observed, nil) != nil {
		writeErr(w, "Could not read the app. Check root SSH, the saved host key and the Compose project.", 409)
		return
	}
	rows, err := h.configHistory(app.ID)
	if err != nil || !h.configAllowed(access, app.ServerID, false) {
		writeErr(w, "App configuration is unavailable.", 503)
		return
	}
	services := []string{}
	for service := range observed.Services {
		services = append(services, service)
	}
	slices.Sort(services)
	var pending *configRevision
	for i := range rows {
		if rows[i].State == "pending" {
			pending = &rows[i]
			break
		}
	}
	bindings := serviceSecrets{}
	if row, err := h.activeConfig(app.ID); err == nil {
		if latest, err := h.openConfig(row); err == nil && bytes.Equal(latest.Recipe, observed.Recipe) {
			bindings = latest.Bindings
		}
	}
	writeJSON(w, map[string]any{
		"services": services, "history": rows, "pending": pending,
		"bindings": bindings,
		"stored":   h.savedSecretNames(access, app), "vaultAvailable": h.appVaultID() != "",
		"canGrant": h.canGrantAppVault(access), "canRollback": h.configAllowed(access, app.ServerID, true),
	}, 200)
}

func (h *Handler) configToken(access *auth.Access, app models.DeployedApp, input configInput, observed hostConfig, candidate []byte, expiry int64) string {
	expires := strconv.FormatInt(expiry, 10)
	input.Review = ""
	data, _ := json.Marshal(input)
	defer clear(data)
	digest := hmac.New(sha256.New, h.encKey)
	for _, field := range []string{"nexus:app-configuration:v1", expires, access.Session.ID, app.ServerID, app.ID, app.ComposePath, observed.Override, observed.Services[input.Service].ID, string(data), string(observed.Recipe), string(candidate)} {
		fmt.Fprintf(digest, "%d:%s", len(field), field)
	}
	return expires + "." + hex.EncodeToString(digest.Sum(nil))
}

func recipeDigest(recipe []byte) string {
	sum := sha256.Sum256(recipe)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (h *Handler) activeConfig(app string) (configRevision, error) {
	var row configRevision
	err := h.db.Where("app_id=? AND state='applied'", app).Order("created_at DESC, id DESC").First(&row).Error
	return row, err
}

func (h *Handler) configDependency(db *gorm.DB, app models.DeployedApp) (bool, error) {
	var count int64
	err := db.Model(&models.ManagedVaultConnection{}).
		Where("server_id=? AND compose_app_id=? AND removed_at IS NULL", app.ServerID, app.ID).Count(&count).Error
	return count != 0, err
}

func (h *Handler) AppConfig(w http.ResponseWriter, r *http.Request) {
	app, access, ok := h.configApp(w, r)
	if !ok {
		return
	}
	var input configInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&input); err != nil || !composeName.MatchString(input.Service) {
		writeErr(w, "Choose a service and valid configuration.", 400)
		return
	}
	allowed := func() bool {
		return h.configAllowed(access, app.ServerID, input.Rollback != "")
	}
	if !allowed() {
		writeErr(w, "App configuration access changed.", 403)
		return
	}
	var count int64
	if err := h.db.Model(&configRevision{}).Where("app_id=? AND state='pending'", app.ID).Count(&count).Error; err != nil || count != 0 {
		writeErr(w, "Reconcile the unfinished change first.", 409)
		return
	}
	if connected, err := h.configDependency(h.db, app); err != nil || connected {
		writeErr(w, "Clean up the app's active Vault connection before changing its configuration.", 409)
		return
	}
	var observed hostConfig
	if err := h.runConfig(r.Context(), app, "inspect", configWorkerInput{Service: input.Service}, &observed, allowed); err != nil || !observed.Matches {
		writeErr(w, "The selected service needs one running container that matches the saved recipe.", 409)
		return
	}
	prepared, snapshot, err := h.prepareConfig(r.Context(), access, app, observed, input)
	if err != nil {
		writeErr(w, err.Error(), 409)
		return
	}
	if !allowed() {
		writeErr(w, "App configuration access changed.", 403)
		return
	}
	now := time.Now().UTC()
	if strings.HasSuffix(r.URL.Path, "/preview") {
		token := h.configToken(access, app, input, observed, snapshot.Recipe, now.Add(reviewWindow).Unix())
		writeJSON(w, map[string]any{"before": prepared.Before, "after": prepared.After, "review": token}, 200)
		return
	}
	deadline, _, found := strings.Cut(input.Review, ".")
	expiry, err := strconv.ParseInt(deadline, 10, 64)
	if !found || err != nil || expiry <= now.Unix() || expiry > now.Add(reviewWindow).Unix() ||
		!hmac.Equal([]byte(input.Review), []byte(h.configToken(access, app, input, observed, snapshot.Recipe, expiry))) {
		writeErr(w, "The review expired or the app changed. Preview the current configuration.", 409)
		return
	}
	files, err := h.resolveAppSecrets(r.Context(), access, app, input.Service, snapshot.Bindings[input.Service])
	if err != nil {
		writeErr(w, "A reviewed secret is no longer available.", 409)
		return
	}
	defer func() {
		for _, data := range files {
			clear(data)
		}
	}()
	row := configRevision{AppID: app.ID, ServerID: app.ServerID, Service: input.Service, State: "pending", CreatedAt: now, CreatedBy: access.User.ID}
	row.ID, err = audit.NewID()
	data, marshalErr := json.Marshal(snapshot)
	defer clear(data)
	if err == nil && marshalErr == nil {
		row.SnapshotEnc, err = nexuscrypto.EncryptDeploymentVariables(h.encKey, row.ID, app.ServerID, data)
	}
	if err != nil || marshalErr != nil || h.db.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&models.DeployedApp{}).Where("id=? AND server_id=? AND status <> 'removing'", app.ID, app.ServerID).Count(&count).Error; err != nil || count != 1 {
			return authorization.ErrDenied
		}
		if connected, err := h.configDependency(tx, app); err != nil || connected {
			return authorization.ErrDenied
		}
		return tx.Create(&row).Error
	}) != nil {
		writeErr(w, "Could not reserve this configuration change.", 409)
		return
	}

	audit.MarkResource(r.Context(), "application", app.ID)
	request := configWorkerInput{
		Service: row.Service, Revision: recipeDigest(observed.Recipe), Override: observed.Override,
		Container: snapshot.PreviousID, Candidate: snapshot.Recipe, Image: snapshot.Image, Operation: row.ID, Secrets: files,
	}
	var receipt configReceipt
	if err := h.runConfig(r.Context(), app, "apply", request, &receipt, func() bool {
		return allowed() && h.appSecretsAllowed(access, app, snapshot.Bindings[row.Service]) == nil
	}); errors.Is(err, authorization.ErrDenied) {
		receipt = configReceipt{ID: row.ID, State: "rejected"}
	}
	if !h.finishConfig(row, receipt, snapshot) {
		writeErr(w, "The result is uncertain. Reconcile this change before applying another.", 502)
		return
	}
	if receipt.State != "applied" {
		writeErr(w, "The change was not applied. Review the current configuration before retrying.", 409)
		return
	}
	writeJSON(w, map[string]string{"id": row.ID, "state": receipt.State}, 200)
}

func (h *Handler) finishConfig(row configRevision, receipt configReceipt, snapshot configSnapshot) bool {
	if receipt.ID != row.ID || !slices.Contains([]string{"applied", "restored", "rejected", "stale"}, receipt.State) {
		return false
	}
	return h.db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&configRevision{}).Where("id=? AND state='pending'", row.ID).Update("state", receipt.State)
		if result.Error != nil || result.RowsAffected == 0 || receipt.State != "applied" {
			return result.Error
		}
		return tx.Exec("UPDATE deployment_policies SET revision=revision+1, needs_config_review=1, config_digest=? WHERE app_id=?",
			recipeDigest(snapshot.Recipe), snapshot.App).Error
	}) == nil
}

func (h *Handler) ReconcileConfig(w http.ResponseWriter, r *http.Request) {
	app, access, ok := h.configApp(w, r)
	if !ok {
		return
	}
	var row configRevision
	if h.db.Where("app_id=? AND state='pending'", app.ID).First(&row).Error != nil {
		writeErr(w, "There is no unfinished change.", 409)
		return
	}
	snapshot, err := h.openConfig(row)
	var observed hostConfig
	if err != nil || h.runConfig(r.Context(), app, "inspect", configWorkerInput{Service: row.Service}, &observed, nil) != nil ||
		!h.configAllowed(access, app.ServerID, false) {
		writeErr(w, "Could not reconcile the managed app.", 409)
		return
	}
	receipt := observed.Receipt
	// An unchanged container and recipe are sufficient evidence that the reserved
	// operation never changed the running service.
	if receipt.ID != row.ID && observed.Matches && bytes.Equal(observed.Recipe, snapshot.Previous) && observed.Services[row.Service].ID == snapshot.PreviousID {
		receipt = configReceipt{ID: row.ID, State: "rejected"}
	}
	if receipt.State == "applied" && (!observed.Matches || !bytes.Equal(observed.Recipe, snapshot.Recipe)) {
		writeErr(w, "The host changed after the recorded operation. Inspect it before applying again.", 409)
		return
	}
	if !h.finishConfig(row, receipt, snapshot) {
		writeErr(w, "The operation still needs inspection on the host.", 409)
		return
	}
	writeJSON(w, map[string]string{"id": row.ID, "state": receipt.State}, 200)
}
