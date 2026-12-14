package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/inventory"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"gorm.io/gorm"
)

type InventoryHandler struct {
	enabled bool
	service *inventory.Service
	key     []byte
}

func (h *InventoryHandler) InfrastructureMap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	query := r.URL.Query()
	depth, err := strconv.Atoi(query.Get("depth"))
	addresses, proxmox, format := query.Get("addresses"), query.Get("proxmox"), query.Get("format")
	if err != nil || (addresses != "" && addresses != "true") || (proxmox != "" && proxmox != "true") ||
		(format != "" && format != "markdown") {
		writeErr(w, "Choose a map depth from 1 to 5.", "bad_request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	page, err := h.service.InfrastructureMap(ctx, access.User.ID, chi.URLParam(r, "id"), chi.URLParam(r, "resource"),
		inventory.MapOptions{Depth: depth, FollowIPs: addresses == "true", FollowProxmoxIDs: proxmox == "true", Report: format == "markdown"})
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, inventory.ErrPage):
		writeErr(w, "Choose a map depth from 1 to 5.", "bad_request", 400)
	case errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Inventory resource unavailable.", "not_found", 404)
	case err != nil:
		writeErr(w, "Infrastructure map unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, page, 200)
	}
}

func (h *InventoryHandler) Explorer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeErr(w, "Invalid Explorer page.", "bad_request", 400)
			return
		}
		limit = parsed
	}
	pinnedOnly := r.URL.Query().Get("pinnedOnly")
	if pinnedOnly != "" && pinnedOnly != "true" && pinnedOnly != "false" {
		writeErr(w, "Invalid Explorer page.", "bad_request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	page, err := h.service.Explorer(ctx, access.User.ID, inventory.ExplorerOptions{
		ServerID: r.URL.Query().Get("serverId"), After: r.URL.Query().Get("after"),
		HostsAfter: r.URL.Query().Get("hostsAfter"), Limit: limit, PinnedOnly: pinnedOnly == "true",
	})
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 404)
	case errors.Is(err, inventory.ErrPage):
		writeErr(w, "Invalid Explorer page.", "bad_request", 400)
	case err != nil:
		writeErr(w, "Explorer unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, page, 200)
	}
}

func (h *InventoryHandler) ExplorerViews(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}

	var result any
	var err error
	status := http.StatusOK
	switch r.Method {
	case http.MethodGet:
		result, err = h.service.ExplorerViews(r.Context(), access.User.ID)
	case http.MethodPost:
		var input inventory.ExplorerViewInput
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid Explorer view.", "bad_request", 400)
			return
		}
		result, err = h.service.CreateExplorerView(r.Context(), access, input)
		status = http.StatusCreated
	case http.MethodDelete:
		err = h.service.DeleteExplorerView(r.Context(), access, chi.URLParam(r, "viewId"))
		status = http.StatusNoContent
	}
	switch {
	case !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, authorization.ErrDenied) || errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Explorer view unavailable.", "not_found", 404)
	case errors.Is(err, inventory.ErrExplorerViewName):
		writeErr(w, "You already saved a view with that name.", "explorer_view_name", 409)
	case errors.Is(err, inventory.ErrExplorerViewLimit):
		writeErr(w, "Delete a saved view before adding another.", "explorer_view_limit", 409)
	case errors.Is(err, inventory.ErrExplorerViewInput):
		writeErr(w, "Invalid Explorer view.", "bad_request", 400)
	case err != nil:
		writeErr(w, "Explorer views unavailable.", "inventory_unavailable", 503)
	case status == http.StatusNoContent:
		w.WriteHeader(status)
	default:
		writeJSON(w, result, status)
	}
}

func (h *InventoryHandler) Search(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	limit := 25
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeErr(w, "Invalid search page.", "bad_request", 400)
			return
		}
		limit = parsed
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	page, err := h.service.Search(ctx, access.User.ID, inventory.SearchOptions{
		Query: r.URL.Query().Get("q"), ServerID: r.URL.Query().Get("serverId"),
		Cursor: r.URL.Query().Get("cursor"), Limit: limit,
	})
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 404)
	case errors.Is(err, inventory.ErrPage):
		writeErr(w, "Use a search of 1–256 characters and a valid page.", "bad_request", 400)
	case err != nil:
		writeErr(w, "Inventory search unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, page, 200)
	}
}

func (h *InventoryHandler) Relationships(w http.ResponseWriter, r *http.Request) { h.page(w, r, false) }
func (h *InventoryHandler) History(w http.ResponseWriter, r *http.Request)       { h.page(w, r, true) }
func (h *InventoryHandler) page(w http.ResponseWriter, r *http.Request, history bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	limit := 50
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeErr(w, "Invalid inventory page.", "bad_request", 400)
			return
		}
		limit = parsed
	}
	var result any
	var err error
	server := chi.URLParam(r, "id")
	if history {
		result, err = h.service.History(access.User.ID, server, r.URL.Query().Get("resourceId"), r.URL.Query().Get("before"), limit)
	} else {
		result, err = h.service.Relationships(access.User.ID, server, r.URL.Query().Get("after"), limit)
	}
	if errors.Is(err, inventory.ErrPage) {
		writeErr(w, "Invalid inventory page.", "bad_request", 400)
		return
	}
	if errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	if err != nil {
		writeErr(w, "Inventory unavailable.", "inventory_unavailable", 503)
		return
	}
	writeJSON(w, result, 200)
}

func NewInventoryHandler(db *gorm.DB, cfg *config.Config, pool *nexusssh.Pool) *InventoryHandler {
	return &InventoryHandler{
		enabled: cfg.InventoryEnabled,
		key:     cfg.EncryptionKey,
		service: &inventory.Service{
			DB: db, Sessions: auth.NewService(db, cfg),
			EnabledDefault:           &cfg.InventoryEnabled,
			AutomationEnabledDefault: cfg.AutomationEnabled,
			Adapter:                  &inventory.SSHAdapter{DB: db, Key: cfg.EncryptionKey, Pool: pool},
		},
	}
}
func (h *InventoryHandler) Proxmox(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, _ := auth.FromContext(r.Context())
	server := chi.URLParam(r, "id")
	var result inventory.ProxmoxProfileView
	var err error
	if r.Method == http.MethodGet {
		result, err = h.service.ProxmoxProfile(access, server)
	} else {
		var input inventory.ProxmoxSettings
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid Proxmox settings.", "bad_request", 400)
			return
		}
		var edit *inventory.ProxmoxSettings
		if r.Method == http.MethodPut {
			edit = &input
		}
		result, err = h.service.ChangeProxmox(access, server, edit, h.key, input.Revision)
	}
	switch {
	case errors.Is(err, authorization.ErrDenied):
		writeErr(w, "Proxmox configuration access is required.", "forbidden", 403)
	case errors.Is(err, inventory.ErrProxmoxProfile):
		writeErr(w, "Check the node, TLS name, CA certificate and API token.", "bad_request", 400)
	case errors.Is(err, inventory.ErrProxmoxChanged):
		writeErr(w, "Proxmox settings changed. Reload them before saving.", "stale", 409)
	case err != nil:
		writeErr(w, "Proxmox settings are unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}
func (h *InventoryHandler) OPNsense(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, _ := auth.FromContext(r.Context())
	server := chi.URLParam(r, "id")
	var result inventory.OPNsenseProfileView
	var err error
	if r.Method == http.MethodGet {
		result, err = h.service.OPNsenseProfile(access, server)
	} else {
		var input inventory.OPNsenseSettings
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid OPNsense settings.", "bad_request", 400)
			return
		}
		var edit *inventory.OPNsenseSettings
		if r.Method == http.MethodPut {
			edit = &input
		}
		result, err = h.service.ChangeOPNsense(access, server, edit, h.key, input.Revision)
	}
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "OPNsense configuration access is required.", "forbidden", 403)
	case errors.Is(err, inventory.ErrOPNsenseProfile):
		writeErr(w, "Check the appliance IP, HTTPS port, certificate and API credentials.", "bad_request", 400)
	case errors.Is(err, inventory.ErrOPNsenseChanged):
		writeErr(w, "OPNsense settings changed. Reload them before saving.", "stale", 409)
	case err != nil:
		writeErr(w, "OPNsense settings are unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}

func (h *InventoryHandler) PiHole(w http.ResponseWriter, r *http.Request) {
	h.dnsAppliance(w, r, inventory.PiHoleDNS, "Pi-hole", "application password")
}

func (h *InventoryHandler) AdGuard(w http.ResponseWriter, r *http.Request) {
	h.dnsAppliance(w, r, inventory.AdGuardDNS, "AdGuard Home", "sign-in credentials")
}

func (h *InventoryHandler) PowerDNS(w http.ResponseWriter, r *http.Request) {
	h.dnsAppliance(w, r, inventory.PowerDNSAuthoritative, "PowerDNS", "API key and zone names")
}

func (h *InventoryHandler) Tailscale(w http.ResponseWriter, r *http.Request) {
	h.tailnet(w, r, inventory.Tailscale)
}

func (h *InventoryHandler) Headscale(w http.ResponseWriter, r *http.Request) {
	h.tailnet(w, r, inventory.Headscale)
}

func (h *InventoryHandler) tailnet(w http.ResponseWriter, r *http.Request, provider inventory.TailnetProvider) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, _ := auth.FromContext(r.Context())
	server := chi.URLParam(r, "id")
	var result inventory.TailnetProfileView
	var err error
	if r.Method == http.MethodGet {
		result, err = h.service.TailnetProfile(access, server, provider)
	} else {
		var input inventory.TailnetSettings
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid tailnet settings.", "bad_request", 400)
			return
		}
		var edit *inventory.TailnetSettings
		if r.Method == http.MethodPut {
			edit = &input
		}
		result, err = h.service.ChangeTailnet(access, server, provider, edit, h.key, input.Revision)
	}
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Tailnet configuration access is required.", "forbidden", 403)
	case errors.Is(err, inventory.ErrTailnetSettings):
		writeErr(w, "Check the tailnet connection and credentials.", "bad_request", 400)
	case errors.Is(err, inventory.ErrTailnetChanged):
		writeErr(w, "Tailnet settings changed. Reload them before saving.", "stale", 409)
	case err != nil:
		writeErr(w, "Tailnet settings are unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}

func (h *InventoryHandler) dnsAppliance(w http.ResponseWriter, r *http.Request, provider inventory.DNSAppliance, name, credentialLabel string) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, _ := auth.FromContext(r.Context())
	server := chi.URLParam(r, "id")
	var result inventory.DNSApplianceProfileView
	var err error
	if r.Method == http.MethodGet {
		result, err = h.service.DNSApplianceProfile(access, server, provider)
	} else {
		var input inventory.DNSApplianceSettings
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid "+name+" settings.", "bad_request", 400)
			return
		}
		var edit *inventory.DNSApplianceSettings
		if r.Method == http.MethodPut {
			edit = &input
		}
		result, err = h.service.ChangeDNSAppliance(access, server, provider, edit, h.key, input.Revision)
	}
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, name+" configuration access is required.", "forbidden", 403)
	case errors.Is(err, inventory.ErrDNSApplianceProfile):
		writeErr(w, "Check the appliance IP, HTTPS port, certificate and "+credentialLabel+".", "bad_request", 400)
	case errors.Is(err, inventory.ErrDNSApplianceChanged):
		writeErr(w, name+" settings changed. Reload them before saving.", "stale", 409)
	case err != nil:
		writeErr(w, name+" settings are unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}

func (h *InventoryHandler) Policy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	server := chi.URLParam(r, "id")
	var result inventory.Policy
	var err error
	if r.Method == http.MethodPut {
		var input inventory.PolicyInput
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid collection policy.", "bad_request", 400)
			return
		}
		result, err = h.service.SavePolicy(r.Context(), access, server, input)
	} else {
		result, err = h.service.Policy(access.User.ID, server)
	}
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, inventory.ErrPolicyInput):
		writeErr(w, "Use intervals of 5–1440 minutes, freshness of 5–10080 minutes, and retention of 0–3650 days.", "bad_request", 400)
	case errors.Is(err, inventory.ErrPolicyConflict):
		writeErr(w, "Collection settings changed. Reload before saving.", "inventory_policy_conflict", 409)
	case errors.Is(err, inventory.ErrPolicyProtected):
		writeErr(w, "Protected hosts require interactive collection. Disable the schedule to save these settings.", "inventory_policy_protected", 422)
	case err != nil:
		writeErr(w, "Collection settings unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}
func (h *InventoryHandler) Documentation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	server := chi.URLParam(r, "id")
	resource := chi.URLParam(r, "resource")
	var result any
	var err error
	if r.Method == http.MethodPut {
		var input struct {
			Metadata *inventory.DocumentMetadata `json:"metadata"`
			Sections *inventory.DocumentSections `json:"sections"`
			Notes    *string                     `json:"notes"`
			Revision *int                        `json:"revision"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 6*(inventory.MaxNoteBytes+inventory.MaxDocumentMetadataBytes+inventory.MaxDocumentSectionsBytes)+1024))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.Notes == nil || input.Revision == nil {
			writeErr(w, "Provide notes and their current revision.", "bad_request", 400)
			return
		}
		edit := inventory.DocumentEdit{Notes: *input.Notes, Revision: *input.Revision, Metadata: input.Metadata, Sections: input.Sections}
		if resource == "" {
			result, err = h.service.SaveDocumentNotes(r.Context(), access, server, edit)
		} else {
			result, err = h.service.SaveAssetNotes(r.Context(), access, server, resource, edit)
		}
	} else if resource != "" {
		result, err = h.service.AssetDocument(r.Context(), access.User.ID, server, resource)
	} else {
		result, err = h.service.Document(r.Context(), access.User.ID, server)
	}
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, inventory.ErrDocumentInput):
		writeErr(w, "Use valid text within the report field limits. Notes may contain at most 32 KiB.", "bad_request", 400)
	case errors.Is(err, inventory.ErrDocumentConflict):
		writeErr(w, "The saved notes changed. Load the latest revision before saving.", "inventory_document_conflict", 409)
	case resource != "" && errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Inventory resource unavailable.", "not_found", 404)
	case err != nil:
		writeErr(w, "Infrastructure documentation unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}
func (h *InventoryHandler) DocumentRevisions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	access, ok := auth.FromContext(r.Context())
	if !ok || !access.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	query := r.URL.Query()
	parse := func(key string) (uint64, bool) {
		if !query.Has(key) {
			return 0, true
		}
		value, err := strconv.ParseUint(query.Get(key), 10, 31)
		return value, err == nil && value > 0 && len(query[key]) == 1
	}
	before, validBefore := parse("before")
	revision, validRevision := parse("revision")
	if !validBefore || !validRevision || (before > 0 && revision > 0) {
		writeErr(w, "Choose a revision or a page cursor.", "bad_request", 400)
		return
	}
	result, err := h.service.DocumentHistory(r.Context(), access.User.ID, chi.URLParam(r, "id"),
		chi.URLParam(r, "resource"), int(before), int(revision))
	switch {
	case errors.Is(err, authorization.ErrDenied) || !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Report or revision unavailable.", "not_found", 404)
	case err != nil:
		writeErr(w, "Could not load note history.", "inventory_unavailable", 503)
	default:
		writeJSON(w, result, 200)
	}
}

func (h *InventoryHandler) Read(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	a, ok := auth.FromContext(r.Context())
	if !ok || !a.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	limit := 100
	var parseErr error
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, parseErr = strconv.Atoi(value)
	}
	if parseErr != nil || limit < 1 || limit > 200 || len(r.URL.Query().Get("after")) > 64 {
		writeErr(w, "Invalid inventory page.", "bad_request", 400)
		return
	}
	snapshot, err := h.service.ReadPage(a.User.ID, chi.URLParam(r, "id"), r.URL.Query().Get("after"), limit)
	if errors.Is(err, inventory.ErrPage) {
		writeErr(w, "Invalid inventory page.", "bad_request", 400)
		return
	}
	if errors.Is(err, authorization.ErrDenied) || !a.AuthorizedNow() {
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
		return
	}
	if err != nil {
		writeErr(w, "Inventory unavailable.", "inventory_unavailable", 503)
		return
	}
	writeJSON(w, snapshot, 200)
}
func (h *InventoryHandler) Discover(w http.ResponseWriter, r *http.Request) {
	if !features.Enabled(h.service.DB, features.Inventory, h.enabled) {
		writeErr(w, "Inventory is disabled.", "feature_disabled", 404)
		return
	}
	a, _ := auth.FromContext(r.Context())
	run, err := h.service.Discover(r.Context(), a.User.ID, chi.URLParam(r, "id"))
	if run.ID != "" {
		audit.MarkResource(r.Context(), "discovery_run", run.ID)
	}
	if err != nil {
		status := 503
		if errors.Is(err, inventory.ErrBusy) {
			status = 409
		}
		writeErr(w, "Discovery unavailable or no longer authorized.", "discovery_unavailable", status)
		return
	}
	if run.Status != "succeeded" {
		audit.MarkFailed(r.Context())
	}
	writeJSON(w, run, 200)
}
