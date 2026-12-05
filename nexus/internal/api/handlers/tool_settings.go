package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"gorm.io/gorm"
)

type ToolSettingsHandler struct {
	DB           *gorm.DB
	Config       *config.Config
	Runtime      *toolruntime.Client
	ManagedVault bool
}

type toolSettingsView struct {
	features.State
	Managed map[string]toolruntime.Status `json:"managed,omitempty"`
}

func (h *ToolSettingsHandler) managed(ctx context.Context, state features.State, selected, action string) toolSettingsView {
	view := toolSettingsView{State: state}
	if h.Runtime == nil {
		return view
	}
	view.Managed = map[string]toolruntime.Status{
		features.Ansible: h.managedStatus(ctx, state, features.Ansible, selected, action),
	}
	if h.ManagedVault {
		view.Managed[features.Vault] = h.managedStatus(ctx, state, features.Vault, selected, action)
	}
	return view
}

func (h *ToolSettingsHandler) managedStatus(ctx context.Context, state features.State, tool, selected, action string) toolruntime.Status {
	if tool != selected {
		action = "inspect"
	}
	request := toolruntime.Request{Protocol: toolruntime.Protocol, Tool: tool, Action: action}
	if action != "inspect" {
		request.Revision = uint64(state.Revision)
		sum := sha256.Sum256([]byte("nexus:tool-setting:v1\x00" + tool + "\x00" + action + "\x00" + strconv.Itoa(state.Revision)))
		request.OperationID = hex.EncodeToString(sum[:16])
	}
	status, err := h.Runtime.Call(ctx, request)
	switch {
	case err != nil:
		status = toolruntime.Status{Requested: state.Tools[tool], State: "degraded", Reason: "unavailable"}
		if errors.Is(err, toolruntime.ErrUncertain) {
			status.Reason = "operation_uncertain"
		}
	case status.Requested != state.Tools[tool] ||
		(action != "inspect" && status.Revision != request.Revision):
		status = toolruntime.Status{Requested: state.Tools[tool], State: "degraded", Reason: "operation_uncertain"}
	}
	return status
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
	if h.Runtime != nil {
		values["managedAnsible"] = true
		if h.ManagedVault {
			values["managedVault"] = true
		}
	}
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
	view := h.managed(r.Context(), state, "", "inspect")
	if !access.AuthorizedNow() {
		writeErr(w, "Settings access revoked.", "forbidden", 403)
		return
	}
	writeJSON(w, view, 200)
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
		action := "inspect"
		tool := chi.URLParam(r, "tool")
		if h.Runtime != nil && (tool == features.Ansible || (tool == features.Vault && h.ManagedVault)) {
			// A newer settings request can win while this one is committing.
			// The helper independently rejects earlier lifecycle revisions.
			current, err := features.Read(h.DB.WithContext(r.Context()), ToolDefaults(h.Config))
			if err == nil && current.Revision == state.Revision && access.AuthorizedNow() {
				action = "disable"
				if *input.Enabled {
					action = "enable"
				}
			}
		}
		view := h.managed(r.Context(), state, tool, action)
		if !access.AuthorizedNow() {
			writeErr(w, "Settings access revoked.", "forbidden", 403)
			return
		}
		writeJSON(w, view, 200)
	}
}
