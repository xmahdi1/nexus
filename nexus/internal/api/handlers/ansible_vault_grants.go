package handlers

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/ansible"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
)

func (h *AnsibleProjectsHandler) ListVaultGrants(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	rows, err := h.Service.VaultGrants(access, chi.URLParam(r, "projectId"))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, struct {
		Grants    []ansible.VaultGrant `json:"grants"`
		CanManage bool                 `json:"canManage"`
	}{rows, h.Service.CanManageVaultGrants(access)}, 200)
}

func (h *AnsibleProjectsHandler) GrantVault(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	var input struct {
		Path     string `json:"path"`
		Field    string `json:"field"`
		Version  int    `json:"version"`
		Password string `json:"password"`
	}
	if !ansibleBody(w, r, &input) {
		return
	}
	row, err := h.Service.GrantVault(access, chi.URLParam(r, "projectId"), input.Path, input.Field, input.Version, input.Password)
	if err != nil {
		h.fail(w, err)
		return
	}
	audit.MarkResource(r.Context(), "ansible_vault_grant", row.ID)
	writeJSON(w, row, http.StatusCreated)
}

func (h *AnsibleProjectsHandler) RevokeVault(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	var input struct {
		Password string `json:"password"`
	}
	if !ansibleBody(w, r, &input) {
		return
	}
	id := chi.URLParam(r, "grantId")
	if err := h.Service.RevokeVault(access, chi.URLParam(r, "projectId"), id, input.Password); err != nil {
		h.fail(w, err)
		return
	}
	audit.MarkResource(r.Context(), "ansible_vault_grant", id)
	w.WriteHeader(http.StatusNoContent)
}
