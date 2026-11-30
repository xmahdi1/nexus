package inventory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

const documentLinkLimit = 100

type AssetDocument struct {
	Document
	Context       *DocumentContext `json:"context,omitempty"`
	ServerTags    string           `json:"serverTags,omitempty"`
	Relationships []Relationship   `json:"relationships"`
}

func observeAsset(tx *gorm.DB, server, id string) (Resource, error) {
	var item Resource
	if !resourceIDPattern.MatchString(id) {
		return item, gorm.ErrRecordNotFound
	}
	err := tx.Take(&item, "server_id=? AND id=?", server, id).Error
	return item, err
}

func assetNotes(tx *gorm.DB, id string) (DocumentNotes, error) {
	var notes DocumentNotes
	err := tx.Table(assetDocumentHistory.table).Select("notes", "revision", "updated_at", "summary", "purpose", "owner", "environment", "tags").
		Order("revision DESC").Take(&notes, "resource_id=?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = nil
	}
	return notes, err
}

func (s *Service) AssetDocument(ctx context.Context, actor, server, id string) (AssetDocument, error) {
	report := AssetDocument{Document: Document{Sources: []SourceResult{}}}
	read := s.DB.WithContext(ctx)
	err := read.Transaction(func(tx *gorm.DB) error {
		if !authorization.New(tx).All(actor, server, "servers.read", "inventory.read", "inventory.export") {
			return authorization.ErrDenied
		}
		resource, err := observeAsset(tx, server, id)
		if err != nil {
			return err
		}
		var host models.Server
		if err := tx.Select("name", "tags").Take(&host, "id=?", server).Error; err != nil {
			return err
		}
		report.ServerName, report.ServerTags = host.Name, host.Tags
		if err := report.loadCollection(tx, server); err != nil {
			return err
		}
		cutoff, err := freshnessCutoff(tx, server)
		if err != nil {
			return err
		}
		if resource.DataState == "fresh" && resource.LastVerifiedAt.Before(cutoff) {
			resource.DataState = "stale"
		}
		details, err := detailsFor(tx, resource)
		if err != nil {
			return err
		}
		report.Resources = []Item{{Resource: resource, Details: details}}
		report.Notes, err = assetNotes(tx, id)
		if err != nil {
			return err
		}
		sameHost := tx.Model(&models.Server{}).Where("servers.id=?", server)
		report.Relationships, report.Limited, err = explorerRelationships(tx, sameHost, []string{id},
			map[string]time.Time{server: cutoff}, documentLinkLimit)
		if err != nil {
			return err
		}
		report.Context, err = documentContext(tx, resource, cutoff)
		return err
	})
	if err != nil {
		return AssetDocument{}, err
	}
	report.Markdown = renderAssetDocument(report, report.Resources[0])
	if !authorization.New(read).All(actor, server, "servers.read", "inventory.read", "inventory.export") {
		return AssetDocument{}, authorization.ErrDenied
	}
	return report, nil
}

func (s *Service) SaveAssetNotes(ctx context.Context, access *auth.Access, server, id, body string, revision int, metadata ...*DocumentMetadata) (DocumentNotes, error) {
	var notes DocumentNotes
	if !validDocumentNotes(body, revision) {
		return notes, ErrDocumentInput
	}
	if access == nil || s.Sessions == nil {
		return notes, authorization.ErrDenied
	}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		sessions := *s.Sessions
		sessions.DB = tx
		actor := access.User.ID
		if _, err := sessions.AccessForSession(access.Session.ID, actor); err != nil {
			return authorization.ErrDenied
		}
		policy := authorization.New(tx)
		if !policy.All(actor, server, "servers.read", "inventory.read", "inventory.export", "inventory.edit") {
			return authorization.ErrDenied
		}
		if _, err := observeAsset(tx, server, id); err != nil {
			return err
		}
		current, err := assetNotes(tx, id)
		if err != nil {
			return err
		}
		if revision != current.Revision {
			return ErrDocumentConflict
		}
		notes = current
		details, valid := editedMetadata(current.Metadata, metadata)
		if !valid {
			return ErrDocumentInput
		}
		if body == current.Notes && details == current.Metadata {
			return nil
		}
		notes = DocumentNotes{Metadata: details, Notes: body, Revision: revision + 1, UpdatedAt: time.Now().UTC()}
		if err := recordDocumentRevision(tx, assetDocumentHistory, id, notes); err != nil {
			return err
		}
		return policy.Record(actor, "inventory.documentation.asset.notes", id, "saved", "")
	})
	if err != nil {
		return DocumentNotes{}, err
	}
	return notes, nil
}

func renderAssetDocument(report AssetDocument, item Item) string {
	var doc strings.Builder
	fmt.Fprintf(&doc, "# %s\n\nHost: %s\n\nResource type: %s\n\n", markdownText(item.DisplayName),
		markdownText(report.ServerName), markdownText(item.Kind))
	if report.ServerTags != "" {
		fmt.Fprintf(&doc, "Host tags: %s\n\n", markdownText(report.ServerTags))
	}
	writeDocumentMetadata(&doc, report.Notes.Metadata)
	doc.WriteString("## Observed inventory\n\n")
	writeDocumentEvidence(&doc, report.Document)
	writeDocumentItem(&doc, item)
	doc.WriteString("\n## Directly observed relationships\n\n")
	if len(report.Relationships) == 0 {
		doc.WriteString("No relationships recorded.\n")
	}
	for _, link := range report.Relationships {
		fmt.Fprintf(&doc, "- %s → %s · %s · %s, %s · verified %s\n", markdownText(link.SourceName),
			markdownText(link.TargetName), markdownText(link.Kind), markdownText(link.Source),
			markdownText(link.DataState), link.LastVerifiedAt.UTC().Format(time.RFC3339))
	}
	if report.Limited {
		fmt.Fprintf(&doc, "\nThis report shows up to %d directly observed relationships.\n", documentLinkLimit)
	}
	writeDocumentContext(&doc, report.Context)
	writeDocumentNotes(&doc, report.Notes.Notes)
	return doc.String()
}
