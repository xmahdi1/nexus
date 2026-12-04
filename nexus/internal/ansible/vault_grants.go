package ansible

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/vault"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrSharedVaultUnavailable = errors.New("shared Vault setup is unavailable")

type VaultGrant struct {
	ID        string     `json:"id" gorm:"primaryKey"`
	ProjectID string     `json:"projectId"`
	VaultID   string     `json:"-"`
	Path      string     `json:"path"`
	Field     string     `json:"field"`
	Version   int        `json:"version"`
	CreatedBy string     `json:"-"`
	CreatedAt time.Time  `json:"createdAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
}

func (VaultGrant) TableName() string { return "ansible_vault_grants" }

func (grant VaultGrant) reference() VaultReference {
	return VaultReference{
		GrantID: grant.ID, Mount: vault.ManagedSecretMount, Path: grant.Path, Field: grant.Field, Version: grant.Version,
	}
}

func (grant VaultGrant) binding() string {
	data, _ := json.Marshal([]any{grant.ID, grant.ProjectID, grant.VaultID, grant.Path, grant.Field, grant.Version})
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func (s *Service) managedVaultID() (string, error) {
	if s.managedProgram == "" || s.managedVault == nil || !s.vaultEnabledNow() {
		return "", ErrSharedVaultUnavailable
	}
	var setups []models.ManagedVaultSetup
	if err := s.DB.Select("id").Where("confirmed_at IS NOT NULL").Limit(2).Find(&setups).Error; err != nil {
		return "", err
	}
	if len(setups) != 1 {
		return "", ErrSharedVaultUnavailable
	}
	return setups[0].ID, nil
}

func (s *Service) VaultGrants(a *auth.Access, project string) ([]VaultGrant, error) {
	if err := s.require(a, "", false, "ansible.projects.read", "secrets.use"); err != nil {
		return nil, err
	}
	vaultID, err := s.managedVaultID()
	if err != nil {
		return nil, err
	}
	if _, err := s.project("", project); err != nil {
		return nil, err
	}
	result := []VaultGrant{}
	err = s.DB.Where("project_id=? AND vault_id=? AND revoked_at IS NULL", project, vaultID).
		Order("path,field,version").Limit(64).Find(&result).Error
	if err == nil {
		err = s.require(a, "", false, "ansible.projects.read", "secrets.use")
	}
	return result, err
}

func (s *Service) requireVaultOwner(a *auth.Access) error {
	if s.managedProgram == "" || a == nil || !a.AuthorizedNow() || !authorization.New(s.DB).
		All(a.User.ID, "", "settings.manage", "integrations.manage", "ansible.projects.manage", "secrets.reveal") {
		return ErrDenied
	}
	var state auth.State
	if s.DB.First(&state, "id=1").Error != nil || state.Mode != "owner" || state.OwnerUserID != a.User.ID {
		return ErrDenied
	}
	return nil
}

func (s *Service) CanManageVaultGrants(a *auth.Access) bool {
	return s.requireVaultOwner(a) == nil
}

func (s *Service) vaultGrantProof(a *auth.Access, password string) error {
	if err := s.requireVaultOwner(a); err != nil {
		return err
	}
	if s.Sessions == nil || len(password) > 1024 || s.Sessions.RequirePassword(a, password) != nil {
		return ErrDenied
	}
	return nil
}

func (s *Service) GrantVault(a *auth.Access, project, path, field string, version int, password string) (VaultGrant, error) {
	if err := s.vaultGrantProof(a, password); err != nil {
		return VaultGrant{}, err
	}
	if !variablePattern.MatchString(field) || version < 1 || vault.ValidateManagedKV("read", path, &version, nil) != nil {
		return VaultGrant{}, ErrInput
	}
	id, err := audit.NewID()
	if err != nil {
		return VaultGrant{}, err
	}
	row := VaultGrant{ID: id, ProjectID: project, Path: path, Field: field, Version: version, CreatedBy: a.User.ID, CreatedAt: time.Now().UTC()}
	err = s.DB.Transaction(func(tx *gorm.DB) error {
		inside := *s
		inside.DB = tx
		if err := inside.requireVaultOwner(a); err != nil {
			return err
		}
		projectRow, err := inside.project("", project)
		if err != nil || projectRow.Archived {
			return ErrDenied
		}
		row.VaultID, err = inside.managedVaultID()
		if err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&VaultGrant{}).Where("project_id=? AND revoked_at IS NULL", project).Count(&count).Error; err != nil {
			return err
		}
		if count >= 64 {
			return ErrConflict
		}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrConflict
		}
		return authorization.New(tx).Record(a.User.ID, "ansible.vault-grant.create", row.ID, "created", "", a.Session.ID)
	})
	return row, err
}

func (s *Service) RevokeVault(a *auth.Access, project, id, password string) error {
	if err := s.vaultGrantProof(a, password); err != nil {
		return err
	}
	return s.DB.Transaction(func(tx *gorm.DB) error {
		inside := *s
		inside.DB = tx
		if err := inside.requireVaultOwner(a); err != nil {
			return err
		}
		update := tx.Model(&VaultGrant{}).Where("id=? AND project_id=? AND revoked_at IS NULL", id, project).
			Update("revoked_at", time.Now().UTC())
		if update.Error != nil {
			return update.Error
		}
		if update.RowsAffected != 1 {
			return ErrConflict
		}
		return authorization.New(tx).Record(a.User.ID, "ansible.vault-grant.revoke", id, "revoked", "", a.Session.ID)
	})
}

func (s *Service) managedGrant(project string, ref VaultReference) (VaultGrant, error) {
	var grant VaultGrant
	vaultID, err := s.managedVaultID()
	if err != nil {
		return grant, err
	}
	if ref.GrantID == "" || s.DB.First(&grant, "id=? AND project_id=? AND vault_id=? AND revoked_at IS NULL",
		ref.GrantID, project, vaultID).Error != nil || grant.reference() != ref {
		return VaultGrant{}, ErrDenied
	}
	return grant, nil
}
