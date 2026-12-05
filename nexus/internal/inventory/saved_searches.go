package inventory

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const savedSearchLimit = 20

var (
	ErrSavedSearchInput = errors.New("invalid saved search")
	ErrSavedSearchName  = errors.New("saved search name in use")
	ErrSavedSearchLimit = errors.New("saved search limit reached")
)

type SavedSearchInput struct {
	Name  string `json:"name"`
	Query string `json:"query"`
}

type SavedSearch struct {
	ID      string `json:"id" gorm:"primaryKey"`
	ActorID string `json:"-"`
	SavedSearchInput
}

func (SavedSearch) TableName() string { return "inventory_saved_searches" }

func (s *Service) SavedSearches(ctx context.Context, actor string) ([]SavedSearch, error) {
	tx := s.DB.WithContext(ctx)
	policy := authorization.New(tx)
	if !policy.Collection(actor, "inventory.read") || !policy.Collection(actor, "servers.read") {
		return nil, authorization.ErrDenied
	}
	searches := []SavedSearch{}
	err := tx.Where("actor_id=?", actor).Order("name, id").Limit(savedSearchLimit).Find(&searches).Error
	return searches, err
}

func (s *Service) CreateSavedSearch(ctx context.Context, access *auth.Access, input SavedSearchInput) (SavedSearch, error) {
	if !validSearchText(input.Query) || !utf8.ValidString(input.Name) || strings.ContainsFunc(input.Name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) {
		return SavedSearch{}, ErrSavedSearchInput
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || len(input.Name) > 80 {
		return SavedSearch{}, ErrSavedSearchInput
	}
	input.Query = strings.TrimSpace(input.Query)
	saved := SavedSearch{ID: rand.Text(), SavedSearchInput: input}
	err := s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		var count int64
		if err := tx.Model(&SavedSearch{}).Where("actor_id=?", actor).Count(&count).Error; err != nil {
			return err
		}
		if count >= savedSearchLimit {
			return ErrSavedSearchLimit
		}
		saved.ActorID = actor
		result := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "actor_id"}, {Name: "name"}}, DoNothing: true,
		}).Create(&saved)
		if result.Error == nil && result.RowsAffected == 0 {
			return ErrSavedSearchName
		}
		return result.Error
	})
	return saved, err
}

func (s *Service) DeleteSavedSearch(ctx context.Context, access *auth.Access, id string) error {
	return s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		result := tx.Where("id=? AND actor_id=?", id, actor).Delete(&SavedSearch{})
		if result.Error == nil && result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		return result.Error
	})
}
