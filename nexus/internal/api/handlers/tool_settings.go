package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"gorm.io/gorm"
)

type ToolSettingsHandler struct {
	DB     *gorm.DB
	Config *config.Config
}

// A settings read failure must never reopen the legacy execution routes.
func legacyOperationsAllowed(w http.ResponseWriter, r *http.Request, db *gorm.DB, supervised bool) bool {
	state, err := features.Read(db.WithContext(r.Context()), features.Values{features.Operations: supervised})
	if err != nil {
		writeErr(w, "Tool availability unavailable.", "settings_unavailable", 503)
		return false
	}
	if state.Tools[features.Operations] {
		writeErr(w, "Use supervised operation controls with a request ID.", "supervised_operation_required", 409)
		return false
	}
	return true
}

func (h *ToolSettingsHandler) Features(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	state, err := features.Read(h.DB.WithContext(r.Context()), ToolDefaults(h.Config))
	if err != nil {
		writeErr(w, "Tool availability unavailable.", "settings_unavailable", 503)
		return
	}
	values := state.Tools
	values["automation"] = values[features.Ansible] || values[features.GitHub]
	writeJSON(w, values, 200)
}

func ToolDefaults(cfg *config.Config) features.Values {
	return features.Values{
		features.Ansible: cfg.AutomationEnabled, features.GitHub: cfg.AutomationEnabled,
		features.Backups: cfg.BackupsEnabled, features.Vault: cfg.VaultEnabled,
		features.Inventory: cfg.InventoryEnabled, features.Jobs: cfg.JobSupervisionEnabled,
		features.Operations: cfg.OperationSupervisionEnabled,
	}
}

func (h *ToolSettingsHandler) Read(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Settings access revoked.", "forbidden", 403)
		return
	}
	state, err := features.Read(h.DB.WithContext(r.Context()), ToolDefaults(h.Config))
	if err != nil {
		writeErr(w, "Tool settings unavailable.", "settings_unavailable", 503)
		return
	}
	if !access.AuthorizedNow() {
		writeErr(w, "Settings access revoked.", "forbidden", 403)
		return
	}
	writeJSON(w, state, 200)
}

func (h *ToolSettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Settings access revoked.", "forbidden", 403)
		return
	}
	var input struct {
		Revision int   `json:"revision"`
		Enabled  *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || input.Enabled == nil {
		writeErr(w, "Choose a tool setting and current revision.", "bad_request", 400)
		return
	}
	var state features.State
	err := h.DB.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
		if !access.AuthorizedNow() || !authorization.New(tx).Check(access.User.ID, "settings.manage", "") {
			return authorization.ErrDenied
		}
		if err := features.Update(tx, input.Revision, chi.URLParam(r, "tool"), *input.Enabled, access.User.ID); err != nil {
			return err
		}
		var err error
		state, err = features.Read(tx, ToolDefaults(h.Config))
		if err != nil {
			return err
		}
		action := "tools.disable"
		if *input.Enabled {
			action = "tools.enable"
		}
		return authorization.New(tx).Record(access.User.ID, action, chi.URLParam(r, "tool"), "allowed", chimw.GetReqID(r.Context()), access.Session.ID)
	})
	switch {
	case errors.Is(err, authorization.ErrDenied):
		writeErr(w, "Settings access revoked.", "forbidden", 403)
	case errors.Is(err, features.ErrConflict):
		writeErr(w, "Tool settings changed. Refresh and try again.", "settings_conflict", 409)
	case errors.Is(err, features.ErrInput):
		writeErr(w, "Invalid tool setting.", "bad_request", 400)
	case err != nil:
		writeErr(w, "Could not save tool settings.", "settings_unavailable", 503)
	default:
		writeJSON(w, state, 200)
	}
}
