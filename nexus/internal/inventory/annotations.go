package inventory

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const explorerPinLimit = 200

var (
	ErrAnnotationInput    = errors.New("invalid resource annotation")
	ErrAnnotationConflict = errors.New("resource label changed")
	ErrPinLimit           = errors.New("personal pin limit reached")
)

type ResourceLabel struct {
	ResourceID string    `gorm:"primaryKey" json:"-"`
	Label      string    `json:"label"`
	Revision   int       `json:"revision"`
	UpdatedBy  string    `json:"-"`
	UpdatedAt  time.Time `json:"-"`
}

func (ResourceLabel) TableName() string { return "inventory_resource_labels" }

type ExplorerPin struct {
	ActorID    string `gorm:"primaryKey"`
	ResourceID string `gorm:"primaryKey"`
	CreatedAt  time.Time
}

func (ExplorerPin) TableName() string { return "inventory_explorer_pins" }

type ResourceAnnotations struct {
	Label    string `json:"label"`
	Revision int    `json:"revision"`
	Pinned   bool   `json:"pinned"`
}

// Overlay reads only accept IDs from an already scoped resource projection.
// Retired observations deliberately have no annotation projection.
func resourceAnnotations(tx *gorm.DB, actor string, resources []Resource) (map[string]*ResourceAnnotations, error) {
	ids := []string{}
	result := map[string]*ResourceAnnotations{}
	for _, resource := range resources {
		if resource.DataState != "retired" {
			ids = append(ids, resource.ID)
			result[resource.ID] = &ResourceAnnotations{}
		}
	}
	if len(ids) == 0 {
		return result, nil
	}
	var labels []ResourceLabel
	if err := tx.Where("resource_id IN ?", ids).Find(&labels).Error; err != nil {
		return nil, err
	}
	for _, label := range labels {
		result[label.ResourceID].Label, result[label.ResourceID].Revision = label.Label, label.Revision
	}
	var pins []ExplorerPin
	if err := tx.Where("actor_id=? AND resource_id IN ?", actor, ids).Find(&pins).Error; err != nil {
		return nil, err
	}
	for _, pin := range pins {
		result[pin.ResourceID].Pinned = true
	}
	return result, nil
}

func activeAnnotatedResource(tx *gorm.DB, actor, server, id string, edit bool) (Resource, error) {
	var resource Resource
	permissions := []string{"servers.read", "inventory.read"}
	if edit {
		permissions = append(permissions, "inventory.edit")
	}
	if !authorization.New(tx).All(actor, server, permissions...) {
		return resource, authorization.ErrDenied
	}
	if !resourceIDPattern.MatchString(id) {
		return resource, gorm.ErrRecordNotFound
	}
	err := tx.Where("id=? AND server_id=? AND data_state<>'retired'", id, server).Take(&resource).Error
	return resource, err
}

func (s *Service) Annotations(ctx context.Context, actor, server, id string) (ResourceAnnotations, error) {
	var result ResourceAnnotations
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		resource, err := activeAnnotatedResource(tx, actor, server, id, false)
		if err != nil {
			return err
		}
		annotations, err := resourceAnnotations(tx, actor, []Resource{resource})
		if err == nil {
			result = *annotations[id]
		}
		return err
	})
	if err == nil {
		err = s.checkExplorerScope(ctx, actor, []string{server})
	}
	return result, err
}

func (s *Service) SaveResourceLabel(ctx context.Context, access *auth.Access, server, id, label string, revision int) (ResourceAnnotations, error) {
	if len(label) > 128 || !utf8.ValidString(label) || revision < 0 || revision >= 2147483647 || strings.ContainsFunc(label, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) {
		return ResourceAnnotations{}, ErrAnnotationInput
	}
	label = strings.TrimSpace(label)
	err := s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		if _, err := activeAnnotatedResource(tx, actor, server, id, true); err != nil {
			return err
		}
		var current ResourceLabel
		err := tx.Take(&current, "resource_id=?", id).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if current.Revision != revision {
			return ErrAnnotationConflict
		}
		if current.Label == label {
			return nil
		}
		// Clearing keeps a revision tombstone so an old editor cannot recreate a stale label.
		row := ResourceLabel{ResourceID: id, Label: label, Revision: revision + 1, UpdatedBy: actor, UpdatedAt: time.Now().UTC()}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "resource_id"}}, DoUpdates: clause.AssignmentColumns([]string{"label", "revision", "updated_by", "updated_at"})}).Create(&row).Error; err != nil {
			return err
		}
		return authorization.New(tx).Record(actor, "inventory.resource.label", id, "saved", "")
	})
	if err != nil {
		return ResourceAnnotations{}, err
	}
	return s.Annotations(ctx, access.User.ID, server, id)
}

func (s *Service) PinResource(ctx context.Context, access *auth.Access, server, id string, pinned bool) (ResourceAnnotations, error) {
	err := s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		if _, err := activeAnnotatedResource(tx, actor, server, id, false); err != nil {
			return err
		}
		if !pinned {
			return tx.Where("actor_id=? AND resource_id=?", actor, id).Delete(&ExplorerPin{}).Error
		}
		var count int64
		if err := tx.Model(&ExplorerPin{}).Where("actor_id=? AND resource_id=?", actor, id).Count(&count).Error; err != nil {
			return err
		}
		if count != 0 {
			return nil
		}
		if err := tx.Model(&ExplorerPin{}).Where("actor_id=?", actor).Count(&count).Error; err != nil {
			return err
		}
		if count >= explorerPinLimit {
			return ErrPinLimit
		}
		return tx.Create(&ExplorerPin{ActorID: actor, ResourceID: id, CreatedAt: time.Now().UTC()}).Error
	})
	if err != nil {
		return ResourceAnnotations{}, err
	}
	return s.Annotations(ctx, access.User.ID, server, id)
}

// Clearing personal preferences reveals no resource IDs, including revoked hosts.
func (s *Service) ClearExplorerPins(ctx context.Context, access *auth.Access) error {
	return s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		return tx.Where("actor_id=?", actor).Delete(&ExplorerPin{}).Error
	})
}
