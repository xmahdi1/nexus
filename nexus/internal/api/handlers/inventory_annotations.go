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

func (h *InventoryHandler) Annotations(w http.ResponseWriter, r *http.Request) {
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
	server, id := chi.URLParam(r, "id"), chi.URLParam(r, "resource")
	var result any
	var err error
	switch r.Method {
	case http.MethodGet:
		result, err = h.service.Annotations(ctx, access.User.ID, server, id)
	case http.MethodDelete:
		err = h.service.ClearExplorerPins(ctx, access)
	case http.MethodPut:
		// Pointer fields distinguish false/empty values from missing input.
		var input struct {
			Label    *string `json:"label"`
			Revision *int    `json:"revision"`
			Pinned   *bool   `json:"pinned"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeErr(w, "Invalid resource annotation.", "bad_request", 400)
			return
		}
		if chi.RouteContext(r.Context()).RoutePattern() == "/api/servers/{id}/inventory/resources/{resource}/pin" {
			if input.Pinned == nil || input.Label != nil || input.Revision != nil {
				err = inventory.ErrAnnotationInput
			} else {
				result, err = h.service.PinResource(ctx, access, server, id, *input.Pinned)
			}
		} else {
			if input.Label == nil || input.Revision == nil || input.Pinned != nil {
				err = inventory.ErrAnnotationInput
			} else {
				result, err = h.service.SaveResourceLabel(ctx, access, server, id, *input.Label, *input.Revision)
			}
		}
	}
	switch {
	case !access.AuthorizedNow():
		writeErr(w, "Inventory access revoked.", "forbidden", 403)
	case errors.Is(err, authorization.ErrDenied), errors.Is(err, gorm.ErrRecordNotFound):
		writeErr(w, "Resource unavailable.", "not_found", 404)
	case errors.Is(err, inventory.ErrAnnotationInput):
		writeErr(w, "Invalid resource annotation.", "bad_request", 400)
	case errors.Is(err, inventory.ErrAnnotationConflict):
		writeErr(w, "The label changed. Refresh before editing.", "annotation_conflict", 409)
	case errors.Is(err, inventory.ErrPinLimit):
		writeErr(w, "Remove a personal pin before adding another.", "pin_limit", 409)
	case err != nil:
		writeErr(w, "Resource annotations unavailable.", "inventory_unavailable", 503)
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, result, 200)
	}
}
