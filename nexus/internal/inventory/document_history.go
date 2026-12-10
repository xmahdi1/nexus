package inventory

import (
	"context"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

const documentHistoryLimit = 20

type documentHistoryStore struct {
	table string
	key   string
}

var (
	hostDocumentHistory  = documentHistoryStore{"inventory_document_history", "server_id"}
	assetDocumentHistory = documentHistoryStore{"inventory_asset_documents", "resource_id"}
)

type DocumentRevisionInfo struct {
	Revision  int       `json:"revision"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type DocumentRevision struct {
	DocumentRevisionInfo
	Metadata DocumentMetadata `gorm:"embedded" json:"metadata"`
	Sections DocumentSections `gorm:"embedded" json:"sections"`
	Notes    string           `json:"notes"`
}

type DocumentHistory struct {
	Items    []DocumentRevisionInfo `json:"items"`
	Before   int                    `json:"before,omitempty"`
	Selected *DocumentRevision      `json:"selected,omitempty"`
}

func recordDocumentRevision(tx *gorm.DB, store documentHistoryStore, id string, notes DocumentNotes) error {
	return tx.Table(store.table).Create(map[string]any{
		store.key: id, "notes": notes.Notes, "revision": notes.Revision, "updated_at": notes.UpdatedAt,
		"summary": notes.Metadata.Summary, "purpose": notes.Metadata.Purpose, "owner": notes.Metadata.Owner,
		"environment": notes.Metadata.Environment, "tags": notes.Metadata.Tags,
		"access_notes": notes.Sections.AccessNotes, "maintenance_windows": notes.Sections.MaintenanceWindows,
		"known_issues": notes.Sections.KnownIssues, "disaster_recovery": notes.Sections.DisasterRecovery,
	}).Error
}

func (s *Service) DocumentHistory(ctx context.Context, actor, server, resource string, before, revision int) (DocumentHistory, error) {
	result := DocumentHistory{Items: []DocumentRevisionInfo{}}
	permissions := []string{"inventory.read", "inventory.export"}
	store, id := hostDocumentHistory, server
	if resource != "" {
		store, id = assetDocumentHistory, resource
		permissions = append(permissions, "servers.read")
	}
	database := s.DB.WithContext(ctx)
	err := database.Transaction(func(tx *gorm.DB) error {
		if server == "" || !authorization.New(tx).All(actor, server, permissions...) {
			return authorization.ErrDenied
		}
		if resource == "" {
			var host models.Server
			if err := tx.Select("id").Take(&host, "id=?", server).Error; err != nil {
				return err
			}
		} else if _, err := observeAsset(tx, server, resource); err != nil {
			return err
		}
		query := tx.Table(store.table).Where(store.key+"=?", id)
		if revision > 0 {
			var selected DocumentRevision
			if err := query.Take(&selected, "revision=?", revision).Error; err != nil {
				return err
			}
			result.Selected = &selected
			return nil
		}
		if before > 0 {
			query = query.Where("revision < ?", before)
		}
		err := query.Select("revision", "updated_at").Order("revision DESC").Limit(documentHistoryLimit + 1).
			Find(&result.Items).Error
		if len(result.Items) > documentHistoryLimit {
			result.Items = result.Items[:documentHistoryLimit]
			result.Before = result.Items[documentHistoryLimit-1].Revision
		}
		return err
	})
	if err != nil {
		return DocumentHistory{}, err
	}
	if !authorization.New(database).All(actor, server, permissions...) {
		return DocumentHistory{}, authorization.ErrDenied
	}
	return result, nil
}
