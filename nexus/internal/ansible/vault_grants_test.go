package ansible

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/toolruntime"
	"github.com/xmahdi1/nexus/internal/vault"
)

func TestManagedVaultGrantBindsProjectFieldAndVersion(t *testing.T) {
	service, owner, otherUser, _, _ := fixture(t)
	state, err := features.Read(service.DB, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Update(service.DB, state.Revision, features.Vault, true, owner.User.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	setup := models.ManagedVaultSetup{
		ID: strings.Repeat("a", 32), OperationID: strings.Repeat("b", 32),
		OwnerID: owner.User.ID, PublicKey: make([]byte, 32), ConfirmedAt: &now,
	}
	if err := service.DB.Create(&setup).Error; err != nil {
		t.Fatal(err)
	}
	service.managedProgram = "fixture-worker"
	var reads int
	var revokeInFlight func()
	service.managedVault = func(_ context.Context, request toolruntime.VaultKVRequest) (vault.KVResult, error) {
		reads++
		if request.Action != "read" || request.Path != "fixture/application" || request.Version == nil || *request.Version != 4 {
			t.Fatal("broker received a different secret")
		}
		if revokeInFlight != nil {
			revokeInFlight()
		}
		return vault.KVResult{
			Data:     []byte(`{"password":"fixture-secret","extra":"ungranted"}`),
			Metadata: &vault.KVMetadata{Version: 4},
		}, nil
	}
	project, err := service.CreateProject(owner, "", "Shared fixtures")
	if err != nil {
		t.Fatal(err)
	}
	const password = "Ansible fixture password"
	if _, err := service.GrantVault(otherUser, project.ID, "fixture/application", "password", 4, password); !errors.Is(err, ErrDenied) {
		t.Fatalf("non-owner grant creation returned %v", err)
	}
	if _, err := service.GrantVault(owner, project.ID, "fixture/application", "password", 4, "incorrect"); !errors.Is(err, ErrDenied) {
		t.Fatalf("grant creation without password proof returned %v", err)
	}
	grant, err := service.GrantVault(owner, project.ID, "fixture/application", "password", 4, password)
	if err != nil {
		t.Fatal(err)
	}
	reference := grant.reference()
	bundle := Bundle{
		Main: "main.yml", Files: map[string]string{"main.yml": "---\n- hosts: all\n  tasks: []\n"},
		Variables: []Variable{{Name: "app_password", Kind: "vault", Required: true}},
	}
	revision, err := service.CreateRevision(owner, "", project.ID, bundle)
	if err != nil {
		t.Fatal(err)
	}
	input := planInput(revision)
	input.Variables = map[string]any{"app_password": reference}
	plan, err := service.Prepare(owner, "", project.ID, input)
	if err != nil || reads != 0 {
		t.Fatal("planning downloaded a secret or failed to bind the grant", err)
	}
	for _, role := range []string{"ansible-approver", "secret-reader"} {
		if err := service.DB.Create(&authorization.Grant{
			ID: "vault-fixture-" + role, PrincipalID: otherUser.User.ID,
			PrincipalKind: "user", RoleID: role, ScopeType: "global", CreatedBy: owner.User.ID, CreatedAt: now,
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.Approve(otherUser, "", plan.ID, plan.Digest, revision.Digest); err != nil || reads != 0 {
		t.Fatal("independent approval retrieved a secret or failed", err)
	}
	cfg, err := service.config(plan.Plan)
	if err != nil || cfg.VaultBindings[grant.ID] != grant.binding() {
		t.Fatal("the plan omitted its exact grant binding", err)
	}
	runtime := NewRuntime(service, nil, true)
	differentField := reference
	differentField.Field = "extra"
	if _, err := runtime.vaultValue(t.Context(), cfg, differentField, nil); !errors.Is(err, ErrDenied) || reads != 0 {
		t.Fatal("ungranted field reached the broker", err)
	}
	wrongProject := cfg
	wrongProject.ProjectID = "another-project"
	if _, err := runtime.vaultValue(t.Context(), wrongProject, reference, nil); !errors.Is(err, ErrDenied) || reads != 0 {
		t.Fatal("unrelated project reused the grant", err)
	}
	if value, err := runtime.vaultValue(t.Context(), cfg, reference, nil); err != nil || value != "fixture-secret" || reads != 1 {
		t.Fatal("approved field did not resolve", err)
	}
	revokeInFlight = func() {
		if err := service.RevokeVault(owner, project.ID, grant.ID, password); err != nil {
			t.Fatal(err)
		}
	}
	if value, err := runtime.vaultValue(t.Context(), cfg, reference, nil); !errors.Is(err, ErrDenied) || value != "" {
		t.Fatal("revocation during a read disclosed the value", err)
	}
	if _, err := runtime.vaultValue(t.Context(), cfg, reference, nil); !errors.Is(err, ErrDenied) || reads != 2 {
		t.Fatal("the revoked grant reached the broker again", err)
	}
	if _, err := service.AuthorizedPlan(plan.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("an outstanding approval survived revocation", err)
	}
}
