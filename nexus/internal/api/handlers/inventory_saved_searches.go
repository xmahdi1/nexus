package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func (h *InventoryHandler) SavedSearches(w http.ResponseWriter, r *http.Request) {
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
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var result any
	var err error
	status := http.StatusOK
	switch r.Method {
	case http.MethodGet:
		result, err = h.service.SavedSearches(ctx, access.User.ID)
	case http.MethodPost:
		var input inventory.SavedSearchInput
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid saved search.", "bad_request", 400)
			return
		}
		result, err = h.service.CreateSavedSearch(ctx, access, input)
		status = http.StatusCreated
	case http.MethodDelete:
		err = h.service.DeleteSavedSearch(ctx, access, chi.URLParam(r, "searchId"))
		status = http.StatusNoContent
	}
	switch {
	case !access.AuthorizedNow() || errors.Is(err, authorization.ErrDenied):
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Saved search unavailable.", "not_found", 404)
	case errors.Is(err, inventory.ErrSavedSearchInput):
		writeErr(w, "Use a valid search and a name up to 80 bytes.", "bad_request", 400)
	case errors.Is(err, inventory.ErrSavedSearchName):
		writeErr(w, "You already saved a search with that name.", "saved_search_name", 409)
	case errors.Is(err, inventory.ErrSavedSearchLimit):
		writeErr(w, "Delete a saved search before adding another.", "saved_search_limit", 409)
	case err != nil:
		writeErr(w, "Saved searches unavailable.", "inventory_unavailable", 503)
	case status == http.StatusNoContent:
		w.WriteHeader(status)
	default:
		writeJSON(w, result, status)
	}
}
