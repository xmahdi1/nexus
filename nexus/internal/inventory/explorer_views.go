package inventory

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"gorm.io/gorm"
)

const explorerViewLimit = 20

var (
	ErrExplorerViewInput = errors.New("invalid Explorer view")
	ErrExplorerViewName  = errors.New("Explorer view name in use")
	ErrExplorerViewLimit = errors.New("Explorer view limit reached")
)

type ExplorerViewSettings struct {
	PinnedOnly bool   `json:"pinnedOnly"`
	ServerID   string `json:"serverId"`
	Mode       string `json:"mode"`
	Layer      string `json:"layer"`
	State      string `json:"state"`
	GroupBy    string `json:"groupBy"`
	Zoom       int    `json:"zoom"`
}

type ExplorerViewInput struct {
	Name string `json:"name"`
	ExplorerViewSettings
}

type ExplorerView struct {
	ID          string `json:"id" gorm:"primaryKey"`
	ActorID     string `json:"-"`
	Unavailable bool   `json:"unavailable,omitempty" gorm:"-"`
	ExplorerViewInput
}

func (ExplorerView) TableName() string { return "inventory_explorer_views" }

func (input ExplorerViewInput) valid() bool {
	if input.Name == "" || len(input.Name) > 80 || len(input.ServerID) > 128 ||
		!utf8.ValidString(input.Name) || !utf8.ValidString(input.ServerID) ||
		input.Zoom < 50 || input.Zoom > 160 {
		return false
	}
	for _, value := range []string{input.Name, input.ServerID} {
		if strings.ContainsFunc(value, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
		}) {
			return false
		}
	}
	return slices.Contains([]string{"table", "tree", "graph"}, input.Mode) &&
		slices.Contains([]string{"all", "network", "virtualization", "runtime", "storage", "proxy", "applications"}, input.Layer) &&
		slices.Contains([]string{"all", "fresh", "stale", "retired"}, input.State) &&
		slices.Contains([]string{"host", "environment", "subnet"}, input.GroupBy)
}

func (s *Service) ExplorerViews(ctx context.Context, actor string) ([]ExplorerView, error) {
	tx := s.DB.WithContext(ctx)
	policy := authorization.New(tx)
	if !policy.Collection(actor, "servers.read") || !policy.Collection(actor, "inventory.read") {
		return nil, authorization.ErrDenied
	}
	views := []ExplorerView{}
	if err := tx.Where("actor_id=?", actor).Order("name, id").Limit(explorerViewLimit).Find(&views).Error; err != nil {
		return nil, err
	}
	hosts := []string{}
	for _, view := range views {
		if view.ServerID != "" {
			hosts = append(hosts, view.ServerID)
		}
	}
	if len(hosts) > 0 {
		var allowed []string
		if err := explorerServers(tx, actor).Where("servers.id IN ?", hosts).Pluck("servers.id", &allowed).Error; err != nil {
			return nil, err
		}
		for i, view := range views {
			if view.ServerID != "" && !slices.Contains(allowed, view.ServerID) {
				views[i] = ExplorerView{ID: view.ID, Unavailable: true}
			}
		}
	}
	return views, nil
}

func (s *Service) CreateExplorerView(ctx context.Context, access *auth.Access, input ExplorerViewInput) (ExplorerView, error) {
	input.Name = strings.TrimSpace(input.Name)
	if !input.valid() {
		return ExplorerView{}, ErrExplorerViewInput
	}
	view := ExplorerView{ID: rand.Text(), ExplorerViewInput: input}
	err := s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		view.ActorID = actor
		policy := authorization.New(tx)
		if input.ServerID != "" && !policy.All(actor, input.ServerID, "servers.read", "inventory.read") {
			return authorization.ErrDenied
		}
		var count int64
		if err := tx.Model(&ExplorerView{}).Where("actor_id=?", actor).Count(&count).Error; err != nil {
			return err
		}
		if count >= explorerViewLimit {
			return ErrExplorerViewLimit
		}
		if err := tx.Model(&ExplorerView{}).Where("actor_id=? AND name=?", actor, input.Name).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return ErrExplorerViewName
		}
		return tx.Create(&view).Error
	})
	return view, err
}

func (s *Service) DeleteExplorerView(ctx context.Context, access *auth.Access, id string) error {
	return s.writeInventoryWithCurrentAccess(ctx, access, func(tx *gorm.DB, actor string) error {
		result := tx.Where("id=? AND actor_id=?", id, actor).Delete(&ExplorerView{})
		if result.Error == nil && result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		return result.Error
	})
}

func (s *Service) writeInventoryWithCurrentAccess(ctx context.Context, access *auth.Access, write func(*gorm.DB, string) error) error {
	if access == nil || s.Sessions == nil {
		return authorization.ErrDenied
	}
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		sessions := *s.Sessions
		sessions.DB = tx
		actor := access.User.ID
		if _, err := sessions.AccessForSession(access.Session.ID, actor); err != nil {
			return authorization.ErrDenied
		}
		policy := authorization.New(tx)
		if !policy.Collection(actor, "servers.read") || !policy.Collection(actor, "inventory.read") {
			return authorization.ErrDenied
		}
		return write(tx, actor)
	})
}
