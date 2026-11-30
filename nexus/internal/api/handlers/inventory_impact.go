package handlers

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func (h *InventoryHandler) Impact(w http.ResponseWriter, r *http.Request) {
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
			writeErr(w, "Invalid impact page.", "bad_request", 400)
			return
		}
		limit = parsed
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	page, err := h.service.Impact(ctx, access.User.ID, chi.URLParam(r, "id"), chi.URLParam(r, "resource"), r.URL.Query().Get("after"), limit)
	switch {
	case !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, authorization.ErrDenied), errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Resource unavailable.", "not_found", 404)
	case errors.Is(err, inventory.ErrPage):
		writeErr(w, "Invalid impact page.", "bad_request", 400)
	case err != nil:
		writeErr(w, "Impact preview unavailable.", "inventory_unavailable", 503)
	default:
		writeJSON(w, page, 200)
	}
}
