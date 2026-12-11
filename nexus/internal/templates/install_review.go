package templates

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
)

const reviewWindow = 10 * time.Minute

type installRequest struct {
	TemplateID string            `json:"templateId"`
	AppName    string            `json:"appName"`
	Variables  map[string]string `json:"variables"`
	Service    string            `json:"service,omitempty"`
	Overrides  string            `json:"overrides,omitempty"`
	Review     string            `json:"review,omitempty"`
}

type installSnapshot struct {
	Version   int               `json:"version"`
	Variables map[string]string `json:"variables"`
	Service   string            `json:"service"`
	Overrides string            `json:"overrides"`
	Compose   string            `json:"compose"`
}

func (h *Handler) readInstall(w http.ResponseWriter, r *http.Request) (installRequest, AppTemplate, bool) {
	var input installRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	if err := decoder.Decode(&input); err != nil || input.TemplateID == "" {
		writeErr(w, "templateId required", http.StatusBadRequest)
		return input, AppTemplate{}, false
	}
	if input.AppName == "" {
		input.AppName = input.TemplateID
	}
	input.AppName = sanitizeName(input.AppName)
	if !appNameRe.MatchString(input.AppName) {
		writeErr(w, "App name must start with a letter or digit and contain 1 to 64 letters, digits or hyphens.", 400)
		return input, AppTemplate{}, false
	}
	tpl, err := h.resolveTemplate(input.TemplateID)
	if err != nil {
		writeErr(w, "Template not found.", http.StatusNotFound)
		return input, tpl, false
	}
	if h.managedVault && isVaultRecipe(tpl) {
		writeErr(w, "Enable the shared Vault service in Settings → Tools.", http.StatusConflict)
		return input, tpl, false
	}
	if tpl.SetupKind != "" {
		writeErr(w, "This application requires its dedicated setup flow; credentials cannot be saved as template variables.", 400)
		return input, tpl, false
	}
	for _, v := range tpl.Vars {
		if input.Variables[v.Name] == "" && v.Default != "" {
			if input.Variables == nil {
				input.Variables = map[string]string{}
			}
			input.Variables[v.Name] = v.Default
		}
		if v.Required && input.Variables[v.Name] == "" {
			writeErr(w, fmt.Sprintf("variable %q is required", v.Name), 400)
			return input, tpl, false
		}
	}
	if isVaultRecipe(tpl) {
		if err := validateVaultVariables(input.Variables); err != nil {
			writeErr(w, err.Error(), 400)
			return input, tpl, false
		}
	}
	return input, tpl, true
}

func (h *Handler) advancedAllowed(access *auth.Access, server string) bool {
	if !access.AuthorizedNow() || len(h.encKey) != 32 {
		return false
	}
	grants := authorization.New(h.db)
	protected, err := grants.Protected(server)
	return err == nil && (!protected || access.RecentMFA()) && grants.Check(access.User.ID, "templates.read", "") &&
		grants.All(access.User.ID, server, "deployments.execute", "compose.write", "secrets.use")
}

func (h *Handler) PreviewInstall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	server := chi.URLParam(r, "id")
	if !h.advancedAllowed(access, server) {
		writeErr(w, "Advanced installation requires Compose write access.", 403)
		return
	}
	input, template, ok := h.readInstall(w, r)
	if !ok {
		return
	}
	if isVaultRecipe(template) {
		writeErr(w, "Use the standard Vault setup.", 400)
		return
	}
	prepared, err := buildAdvancedRecipe(template.Compose, input.Service, input.Overrides, input.Variables)
	if err != nil {
		writeErr(w, err.Error(), 400)
		return
	}
	if !h.advancedAllowed(access, server) {
		writeErr(w, "Deployment access changed.", 403)
		return
	}
	token := ""
	if prepared.Compose != "" {
		token = h.installReview(access.Session.ID, server, input, prepared, time.Now().Add(reviewWindow).Unix())
	}
	writeJSON(w, map[string]any{"services": prepared.Services, "before": prepared.Before, "after": prepared.After, "changes": prepared.Changes, "review": token}, 200)
}

func (h *Handler) installReview(session, server string, input installRequest, recipe advancedRecipe, expiry int64) string {
	expires := strconv.FormatInt(expiry, 10)
	input.Review = ""
	encoded, _ := json.Marshal(input)
	defer clear(encoded)
	digest := hmac.New(sha256.New, h.encKey)
	for _, part := range []string{"nexus:advanced-install:v1", expires, session, server, string(encoded), recipe.Base, recipe.Compose} {
		fmt.Fprintf(digest, "%d:%s", len(part), part)
	}
	return expires + "." + hex.EncodeToString(digest.Sum(nil))
}

func (h *Handler) validInstallReview(session, server string, input installRequest, recipe advancedRecipe, now time.Time) bool {
	deadline, token, found := strings.Cut(input.Review, ".")
	expires, err := strconv.ParseInt(deadline, 10, 64)
	return found && len(token) == 64 && err == nil && expires > now.Unix() && expires <= now.Add(reviewWindow).Unix() && recipe.Compose != "" &&
		hmac.Equal([]byte(input.Review), []byte(h.installReview(session, server, input, recipe, expires)))
}
