package inventory

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

const explorerHostLimit = 100
const explorerLinkLimit = 1000

type ExplorerOptions struct {
	ServerID, After, HostsAfter string
	PinnedOnly                  bool
	Limit                       int
}

type ExplorerHost struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	Tags              string         `json:"tags"`
	Environment       string         `json:"environment,omitempty"`
	CollectionStatus  string         `json:"collectionStatus"`
	CollectionWarning string         `json:"collectionWarning"`
	CollectedAt       *time.Time     `json:"collectedAt"`
	FreshnessMinutes  int            `json:"freshnessMinutes"`
	Sources           []SourceResult `json:"sources"`
}

type ExplorerItem struct {
	Item
	Subnet      string               `json:"subnet,omitempty"`
	Annotations *ResourceAnnotations `json:"annotations,omitempty"`
}

type ExplorerPage struct {
	Items         []ExplorerItem `json:"items"`
	Relationships []Relationship `json:"relationships"`
	Hosts         []ExplorerHost `json:"hosts"`
	Next          string         `json:"next"`
	HostsNext     string         `json:"hostsNext"`
	LinksLimited  bool           `json:"linksLimited"`
}

func explorerServers(tx *gorm.DB, actor string) *gorm.DB {
	policy := authorization.New(tx)
	return policy.ServerQuery(actor, "inventory.read").Where(
		"servers.id IN (?)", policy.ServerQuery(actor, "servers.read").Select("servers.id"),
	)
}

// Explorer reads a bounded window of existing observations. A host group is a
// presentation boundary; only stored discovery relationships become edges.
func (s *Service) Explorer(ctx context.Context, actor string, options ExplorerOptions) (ExplorerPage, error) {
	page := ExplorerPage{Items: []ExplorerItem{}, Relationships: []Relationship{}, Hosts: []ExplorerHost{}}
	if options.Limit < 1 || options.Limit > 200 ||
		(options.After != "" && !resourceIDPattern.MatchString(options.After)) ||
		len(options.ServerID) > 128 || len(options.HostsAfter) > 128 ||
		strings.ContainsAny(options.ServerID+options.HostsAfter, "\x00\r\n") {
		return page, ErrPage
	}
	ids := []string{}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		policy := authorization.New(tx)
		if !policy.Collection(actor, "inventory.read") || !policy.Collection(actor, "servers.read") {
			return authorization.ErrDenied
		}
		allowed := func() *gorm.DB {
			q := explorerServers(tx, actor)
			if options.ServerID != "" {
				q = q.Where("servers.id=?", options.ServerID)
			}
			return q
		}
		if options.ServerID != "" {
			var count int64
			if err := allowed().Count(&count).Error; err != nil {
				return err
			}
			if count == 0 {
				return authorization.ErrDenied
			}
		}
		var hosts []models.Server
		if err := allowed().Select("servers.id", "servers.name", "servers.tags").
			Where("servers.id>?", options.HostsAfter).Order("servers.id").Limit(explorerHostLimit + 1).Find(&hosts).Error; err != nil {
			return err
		}
		if len(hosts) > explorerHostLimit {
			hosts = hosts[:explorerHostLimit]
			page.HostsNext = hosts[len(hosts)-1].ID
		}
		var resources []Resource
		resourceQuery := tx.Where("server_id IN (?) AND id>?", allowed().Select("servers.id"), options.After)
		if options.PinnedOnly {
			resourceQuery = resourceQuery.Where("data_state<>'retired' AND id IN (?)", tx.Model(&ExplorerPin{}).Select("resource_id").Where("actor_id=?", actor))
		}
		if err := resourceQuery.
			Order("id").Limit(options.Limit + 1).Find(&resources).Error; err != nil {
			return err
		}
		if len(resources) > options.Limit {
			resources = resources[:options.Limit]
			page.Next = resources[len(resources)-1].ID
		}
		known := map[string]bool{}
		for _, host := range hosts {
			known[host.ID] = true
		}
		missing := []string{}
		for _, resource := range resources {
			if !known[resource.ServerID] {
				missing = append(missing, resource.ServerID)
				known[resource.ServerID] = true
			}
		}
		// Include parent names for this resource window even beyond the host
		// selector's page. Both queries use the same permission intersection.
		if len(missing) != 0 {
			var extra []models.Server
			if err := allowed().Select("servers.id", "servers.name", "servers.tags").Where("servers.id IN ?", missing).Find(&extra).Error; err != nil {
				return err
			}
			hosts = append(hosts, extra...)
		}
		for _, host := range hosts {
			ids = append(ids, host.ID)
		}
		var cutoffs map[string]time.Time
		var err error
		page.Hosts, cutoffs, err = explorerHostDetails(tx, hosts)
		if err != nil {
			return err
		}
		annotations, err := resourceAnnotations(tx, actor, resources)
		if err != nil {
			return err
		}
		nodes := make([]string, 0, len(resources))
		for _, resource := range resources {
			if resource.DataState == "fresh" && resource.LastVerifiedAt.Before(cutoffs[resource.ServerID]) {
				resource.DataState = "stale"
			}
			details, err := detailsFor(tx, resource)
			if err != nil {
				return err
			}
			item := ExplorerItem{Item: Item{resource, details}, Annotations: annotations[resource.ID]}
			if address, ok := details.(NetworkAddress); ok && resource.DataState != "retired" {
				item.Subnet = observedSubnet(address)
			}
			page.Items = append(page.Items, item)
			nodes = append(nodes, resource.ID)
		}
		page.Relationships, page.LinksLimited, err = explorerRelationships(tx, allowed(), nodes, cutoffs, explorerLinkLimit)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return ExplorerPage{}, err
	}
	// A collection permission can remain valid while access to one returned
	// host is revoked. Recheck the complete returned scope before serialization.
	if err := s.checkExplorerScope(ctx, actor, ids); err != nil {
		return ExplorerPage{}, err
	}
	if err := loadExplorerEnvironments(s.DB.WithContext(ctx), actor, ids, page.Hosts); err != nil {
		return ExplorerPage{}, err
	}
	sort.Slice(page.Hosts, func(i, j int) bool { return page.Hosts[i].ID < page.Hosts[j].ID })
	return page, nil
}

func loadExplorerEnvironments(tx *gorm.DB, actor string, ids []string, hosts []ExplorerHost) error {
	if len(ids) == 0 {
		return nil
	}
	allowed := explorerServers(tx, actor).Where("servers.id IN (?)", authorization.New(tx).ServerQuery(actor, "inventory.export").Select("servers.id")).Select("servers.id")
	var notes []DocumentNotes
	if err := tx.Select("server_id", "environment").Where("server_id IN ? AND server_id IN (?) AND environment <> ''",
		ids, allowed).Find(&notes).Error; err != nil {
		return err
	}
	byHost := make(map[string]string, len(notes))
	for _, note := range notes {
		byHost[note.ServerID] = strings.TrimSpace(note.Metadata.Environment)
	}
	for i := range hosts {
		hosts[i].Environment = byHost[hosts[i].ID]
	}
	return nil
}

func observedSubnet(address NetworkAddress) string {
	ip, err := netip.ParseAddr(address.Address)
	if err != nil || !ip.IsGlobalUnicast() {
		return ""
	}
	prefix := netip.PrefixFrom(ip, address.PrefixLength)
	if !prefix.IsValid() {
		return ""
	}
	return prefix.Masked().String()
}

func explorerHostDetails(tx *gorm.DB, hosts []models.Server) ([]ExplorerHost, map[string]time.Time, error) {
	result := make([]ExplorerHost, 0, len(hosts))
	ids := []string{}
	cutoffs := map[string]time.Time{}
	if len(hosts) == 0 {
		return result, cutoffs, nil
	}
	for _, host := range hosts {
		ids = append(ids, host.ID)
		p, err := collectionPolicy(tx, host.ID)
		if err != nil {
			return nil, nil, err
		}
		cutoffs[host.ID] = time.Now().UTC().Add(-time.Duration(p.FreshnessMinutes) * time.Minute)
		result = append(result, ExplorerHost{ID: host.ID, Name: host.Name, Tags: host.Tags,
			FreshnessMinutes: p.FreshnessMinutes, CollectionStatus: "never_collected", Sources: []SourceResult{}})
	}
	var runs []Run
	if err := tx.Table("discovery_runs AS run").Where("run.server_id IN ?", ids).
		Where("run.id=(SELECT latest.id FROM discovery_runs latest WHERE latest.server_id=run.server_id ORDER BY latest.started_at DESC, latest.id DESC LIMIT 1)").Find(&runs).Error; err != nil {
		return nil, nil, err
	}
	latest := map[string]Run{}
	runIDs := []string{}
	for _, run := range runs {
		latest[run.ServerID] = run
		runIDs = append(runIDs, run.ID)
	}
	sources := []SourceResult{}
	if len(runIDs) != 0 {
		if err := tx.Where("run_id IN ? AND server_id IN ?", runIDs, ids).Order("source").Find(&sources).Error; err != nil {
			return nil, nil, err
		}
	}
	for i := range result {
		host := &result[i]
		if run, ok := latest[host.ID]; ok {
			host.CollectionStatus, host.CollectionWarning, host.CollectedAt = run.Status, run.Warning, run.FinishedAt
			for _, source := range sources {
				if source.ServerID == host.ID && source.RunID == run.ID {
					host.Sources = append(host.Sources, source)
				}
			}
		}
	}
	return result, cutoffs, nil
}

func explorerRelationships(tx *gorm.DB, allowed *gorm.DB, nodes []string, cutoffs map[string]time.Time, limit int) ([]Relationship, bool, error) {
	items := []Relationship{}
	limited := false
	if len(nodes) != 0 {
		if err := tx.Table("inventory_relationships AS link").
			Select("link.*, src.display_name AS source_name, dst.display_name AS target_name").
			Joins("JOIN inventory_resources src ON src.id=link.source_id AND src.server_id=link.server_id").
			Joins("JOIN inventory_resources dst ON dst.id=link.target_id AND dst.server_id=link.server_id").
			Where("link.server_id IN (?) AND (src.id IN ? OR dst.id IN ?)", allowed.Select("servers.id"), nodes, nodes).
			Order("link.id").Limit(limit + 1).Scan(&items).Error; err != nil {
			return nil, false, err
		}
		if len(items) > limit {
			limited = true
			items = items[:limit]
		}
		for i := range items {
			link := &items[i]
			if link.DataState == "fresh" && link.LastVerifiedAt.Before(cutoffs[link.ServerID]) {
				link.DataState = "stale"
			}
		}
	}

	if err := relationshipEvidence(tx, items); err != nil {
		return nil, false, err
	}
	return items, limited, nil
}

func (s *Service) checkExplorerScope(ctx context.Context, actor string, ids []string) error {
	if len(ids) != 0 {
		var count int64
		if err := explorerServers(s.DB.WithContext(ctx), actor).Where("servers.id IN ?", ids).Count(&count).Error; err != nil {
			return err
		}
		if count != int64(len(ids)) {
			return authorization.ErrDenied
		}
	}
	return nil
}
