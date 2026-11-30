package inventory

import (
	"context"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

type searchResourceLabels struct {
	label, tags string
}

// Call only with hosts from the bounded, already authorized search window.
func searchExportHosts(tx *gorm.DB, actor string, ids []string) ([]string, error) {
	result := []string{}
	if len(ids) == 0 {
		return result, nil
	}
	err := authorization.New(tx).ServerQuery(actor, "inventory.export").Where("servers.id IN ?", ids).Pluck("servers.id", &result).Error
	return result, err
}

func hostSearchTags(tx *gorm.DB, actor string, hosts []models.Server) (map[string]string, []string, error) {
	result := map[string]string{}
	ids := []string{}
	for _, host := range hosts {
		ids = append(ids, host.ID)
	}
	allowed, err := searchExportHosts(tx, actor, ids)
	if err != nil || len(allowed) == 0 {
		return result, allowed, err
	}
	var rows []struct{ ServerID, Tags string }
	// Never load notes, other metadata or historical revisions into search.
	if err := tx.Table("inventory_documents").Select("server_id,tags").Where("server_id IN ?", allowed).Scan(&rows).Error; err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		result[row.ServerID] = row.Tags
	}
	return result, allowed, nil
}

func resourceSearchLabels(tx *gorm.DB, actor string, resources []Resource) (map[string]searchResourceLabels, []string, error) {
	result := map[string]searchResourceLabels{}
	ids := []string{}
	hosts := map[string]bool{}
	for _, resource := range resources {
		if !searchableKind(resource.Kind) {
			continue
		}
		hosts[resource.ServerID] = true
		ids = append(ids, resource.ID)
	}
	if len(ids) == 0 {
		return result, nil, nil
	}
	var labels []struct{ ResourceID, Label string }
	if err := tx.Table("inventory_resource_labels AS label").Select("label.resource_id,label.label").
		Joins("JOIN inventory_resources resource ON resource.id=label.resource_id").
		Where("resource.id IN ? AND resource.data_state<>'retired'", ids).Scan(&labels).Error; err != nil {
		return nil, nil, err
	}
	for _, label := range labels {
		result[label.ResourceID] = searchResourceLabels{label: label.Label}
	}
	hostIDs := []string{}
	for id := range hosts {
		hostIDs = append(hostIDs, id)
	}
	allowed, err := searchExportHosts(tx, actor, hostIDs)
	if err != nil || len(allowed) == 0 {
		return result, allowed, err
	}
	var tags []struct{ ResourceID, Tags string }
	if err := tx.Table("inventory_asset_documents AS doc").Select("doc.resource_id,doc.tags").
		Joins("JOIN inventory_resources resource ON resource.id=doc.resource_id").
		Where("resource.id IN ? AND resource.server_id IN ?", ids, allowed).
		Where("doc.revision=(SELECT MAX(latest.revision) FROM inventory_asset_documents latest WHERE latest.resource_id=doc.resource_id)").Scan(&tags).Error; err != nil {
		return nil, nil, err
	}
	for _, tag := range tags {
		value := result[tag.ResourceID]
		value.tags = tag.Tags
		result[tag.ResourceID] = value
	}
	return result, allowed, nil
}

func (s *Service) checkSearchExportScope(ctx context.Context, actor string, hosts map[string]bool) error {
	ids := []string{}
	for id := range hosts {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	allowed, err := searchExportHosts(s.DB.WithContext(ctx), actor, ids)
	if err != nil {
		return err
	}
	if len(allowed) != len(ids) {
		return authorization.ErrDenied
	}
	return nil
}
