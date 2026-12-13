package inventory

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

type impactRule struct {
	kind, from, to, basis string
	sources               []string
	providerIsSource      bool
}

// Only directions supported by the collectors belong here. Project membership,
// resolver configuration and certificate candidates are not dependency proof.
var impactRules = []impactRule{
	{"runs", "host", "container", "containment", []string{"docker"}, true},
	{"manages", "host", "service", "containment", []string{"systemd"}, true},
	{"listens", "host", "port", "containment", []string{"ss"}, true},
	{"exposes", "container", "port", "containment", []string{"docker"}, true},
	{"has_interface", "host", "interface", "containment", []string{addressSource, pfsenseAddressSource}, true},
	{"has_address", "interface", "address", "containment", []string{addressSource, pfsenseAddressSource}, true},
	{"has_route", "host", "route", "containment", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}, true},
	{"has_device", "host", "block_device", "containment", []string{blockDevicesSource}, true},
	{"has_mount", "host", "mount", "containment", []string{mountsSource}, true},
	{"has_docker_network", "host", "docker_network", "containment", []string{dockerNetworkSource}, true},
	{"has_docker_volume", "host", "docker_volume", "containment", []string{dockerVolumeSource}, true},
	{"has_docker_image", "host", "docker_image", "containment", []string{dockerImageSource}, true},
	{"uses_interface", "route", "interface", "reference", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}, false},
	{"uses_gateway", "route", "gateway_address", "reference", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}, false},
	{"uses_configured_upstream", "proxy_route", "proxy_upstream", "reference", []string{nginxSource, caddySource}, false},
	{"uses_device", "mount", "block_device", "reference", []string{mountsSource}, false},
	{"attached_to_network", "container", "docker_network", "reference", []string{"docker"}, false},
	{"mounts_volume", "container", "docker_volume", "reference", []string{"docker"}, false},
	{"uses_image", "container", "docker_image", "reference", []string{"docker"}, false},
}

type ImpactResource struct {
	ID             string               `json:"id"`
	ServerID       string               `json:"serverId"`
	Kind           string               `json:"kind"`
	DisplayName    string               `json:"displayName"`
	DataState      string               `json:"dataState"`
	LastVerifiedAt time.Time            `json:"lastVerifiedAt"`
	Annotations    *ResourceAnnotations `json:"annotations,omitempty"`
}

type ImpactItem struct {
	Dependent    ImpactResource `json:"dependent"`
	Relationship Relationship   `json:"relationship"`
	Basis        string         `json:"basis"`
}

type ImpactPage struct {
	Resource         ImpactResource `json:"resource"`
	Items            []ImpactItem   `json:"items"`
	Next             string         `json:"next"`
	Supported        bool           `json:"supported"`
	Warnings         []string       `json:"warnings"`
	Sources          []SourceResult `json:"sources"`
	CollectedAt      *time.Time     `json:"collectedAt"`
	CollectionStatus string         `json:"collectionStatus"`
	FreshnessMinutes int            `json:"freshnessMinutes"`
}

func impactRuleSQL(provider string) (string, []any) {
	clauses := []string{}
	args := []any{}
	for _, rule := range impactRules {
		clause := "(link.kind=? AND src.kind=? AND dst.kind=? AND link.source IN ?"
		args = append(args, rule.kind, rule.from, rule.to, rule.sources)
		if provider != "" {
			if rule.providerIsSource {
				clause += " AND src.id=?"
			} else {
				clause += " AND dst.id=?"
			}
			args = append(args, provider)
		}
		clauses = append(clauses, clause+")")
	}
	return "(" + strings.Join(clauses, " OR ") + ")", args
}

func impactSources(kind string, sources []SourceResult) []string {
	for _, source := range sources {
		if source.Source != pfsenseAddressSource {
			continue
		}
		switch kind {
		case "host":
			return pfsenseCollectorSources[:]
		case "interface":
			return pfsenseCollectorSources[1:]
		case "gateway_address":
			return pfsenseCollectorSources[2:]
		}
	}
	switch kind {
	case "host":
		return collectorSources[:]
	case "container":
		return []string{"docker"}
	case "interface":
		return []string{addressSource, routes4Source, routes6Source}
	case "gateway_address":
		return []string{routes4Source, routes6Source}
	case "proxy_upstream":
		return []string{nginxSource, caddySource}
	case "block_device":
		return []string{blockDevicesSource, mountsSource}
	case "docker_network":
		return []string{dockerNetworkSource, "docker"}
	case "docker_volume":
		return []string{dockerVolumeSource, "docker"}
	case "docker_image":
		return []string{dockerImageSource, "docker"}
	default:
		return nil
	}
}

func impactResource(resource Resource, cutoff time.Time, annotation *ResourceAnnotations) ImpactResource {
	if resource.DataState == "fresh" && resource.LastVerifiedAt.Before(cutoff) {
		resource.DataState = "stale"
	}
	return ImpactResource{resource.ID, resource.ServerID, resource.Kind, resource.DisplayName, resource.DataState, resource.LastVerifiedAt, annotation}
}

// Impact projects direct same-host observations. It does not traverse edges,
// contact a host, evaluate an operation or certify that an action is safe.
func (s *Service) Impact(ctx context.Context, actor, server, id, after string, limit int) (ImpactPage, error) {
	page := ImpactPage{Items: []ImpactItem{}, Warnings: []string{}, Sources: []SourceResult{}}
	if limit < 1 || limit > 100 || !resourceIDPattern.MatchString(id) || (after != "" && !resourceIDPattern.MatchString(after)) || len(server) > 128 || strings.ContainsAny(server, "\x00\r\n") {
		return page, ErrPage
	}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if !authorization.New(tx).All(actor, server, "servers.read", "inventory.read") {
			return authorization.ErrDenied
		}
		var target Resource
		if err := tx.Take(&target, "id=? AND server_id=?", id, server).Error; err != nil {
			return err
		}
		var host models.Server
		if err := tx.Select("id", "name", "tags").Take(&host, "id=?", server).Error; err != nil {
			return err
		}
		hosts, cutoffs, err := explorerHostDetails(tx, []models.Server{host})
		if err != nil {
			return err
		}
		cutoff := cutoffs[server]
		annotations, err := resourceAnnotations(tx, actor, []Resource{target})
		if err != nil {
			return err
		}
		page.Resource = impactResource(target, cutoff, annotations[id])
		collection := hosts[0]
		requiredSources := impactSources(target.Kind, collection.Sources)
		page.Supported = len(requiredSources) > 0
		page.CollectionStatus, page.CollectedAt, page.FreshnessMinutes = collection.CollectionStatus, collection.CollectedAt, collection.FreshnessMinutes
		warn := func(code string) {
			if !slices.Contains(page.Warnings, code) {
				page.Warnings = append(page.Warnings, code)
			}
		}
		if !page.Supported {
			warn("kind_unsupported")
		}
		if target.DataState == "retired" {
			warn("resource_retired")
			return nil
		}
		if page.Resource.DataState != "fresh" {
			warn("resource_stale")
		}
		if collection.CollectedAt == nil {
			warn("collection_missing")
		} else if collection.CollectedAt.Before(cutoff) {
			warn("collection_stale")
		}
		if collection.CollectionStatus != "succeeded" {
			warn("collection_incomplete")
		}
		for _, required := range requiredSources {
			found := false
			for _, source := range collection.Sources {
				if source.Source != required {
					continue
				}
				found = true
				page.Sources = append(page.Sources, source)
				if source.Status != "ok" {
					warn("source_unavailable")
				}
				if source.CollectedAt.Before(cutoff) {
					warn("source_stale")
				}
			}
			if !found {
				warn("source_unavailable")
			}
		}
		base := func() *gorm.DB {
			return tx.Table("inventory_relationships AS link").
				Joins("JOIN inventory_resources src ON src.id=link.source_id AND src.server_id=link.server_id").
				Joins("JOIN inventory_resources dst ON dst.id=link.target_id AND dst.server_id=link.server_id").
				Where("link.server_id=? AND (src.id=? OR dst.id=?)", server, id, id)
		}
		exists := func(query *gorm.DB) (bool, error) {
			var rows []struct{ ID string }
			err := query.Select("link.id").Limit(1).Scan(&rows).Error
			return len(rows) > 0, err
		}
		known, args := impactRuleSQL("")
		unknown, err := exists(base().Where("NOT "+known, args...))
		if err != nil {
			return err
		}
		if unknown {
			warn("unclassified_relationships")
		}
		if !page.Supported {
			return nil
		}
		dependencies, args := impactRuleSQL(id)
		retired, err := exists(base().Where(dependencies, args...).Where("link.data_state='retired' OR src.data_state='retired' OR dst.data_state='retired'"))
		if err != nil {
			return err
		}
		if retired {
			warn("retired_relationships")
		}
		var links []Relationship
		if err := base().Select("link.*, src.display_name AS source_name, dst.display_name AS target_name").
			Where(dependencies, args...).Where("link.data_state<>'retired' AND src.data_state<>'retired' AND dst.data_state<>'retired' AND link.id>?", after).
			Order("link.id").Limit(limit + 1).Scan(&links).Error; err != nil {
			return err
		}
		if len(links) > limit {
			links = links[:limit]
			page.Next = links[len(links)-1].ID
			warn("more_relationships")
		}
		if err := relationshipEvidence(tx, links); err != nil {
			return err
		}
		ids := []string{}
		for _, link := range links {
			ids = append(ids, link.SourceID, link.TargetID)
		}
		resources := []Resource{}
		if len(ids) > 0 {
			if err := tx.Where("server_id=? AND id IN ?", server, ids).Find(&resources).Error; err != nil {
				return err
			}
		}
		annotations, err = resourceAnnotations(tx, actor, resources)
		if err != nil {
			return err
		}
		byID := map[string]Resource{}
		for _, resource := range resources {
			byID[resource.ID] = resource
		}
		for _, link := range links {
			if link.DataState == "fresh" && link.LastVerifiedAt.Before(cutoff) {
				link.DataState = "stale"
			}
			if link.DataState != "fresh" {
				warn("relationship_stale")
			}
			if link.Evidence.Confidence != "observed" {
				warn("provenance_unavailable")
			}
			for _, rule := range impactRules {
				if rule.kind != link.Kind {
					continue
				}
				dependentID := link.SourceID
				if rule.providerIsSource {
					dependentID = link.TargetID
				}
				resource := impactResource(byID[dependentID], cutoff, annotations[dependentID])
				if resource.DataState != "fresh" {
					warn("dependent_stale")
				}
				page.Items = append(page.Items, ImpactItem{resource, link, rule.basis})
				break
			}
		}
		return nil
	})
	if err == nil {
		err = s.checkExplorerScope(ctx, actor, []string{server})
	}
	if err != nil {
		return ImpactPage{}, err
	}
	return page, nil
}
