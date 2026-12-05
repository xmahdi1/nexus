package inventory

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

const searchResourceWindow = 500
const searchHostWindow = 100

type SearchOptions struct {
	Query, ServerID, Cursor string
	Limit                   int
}

type SearchItem struct {
	Item
	SharedLabel   string   `json:"sharedLabel,omitempty"`
	ReportTags    string   `json:"reportTags,omitempty"`
	MatchedFields []string `json:"matchedFields"`
}

type SearchHost struct {
	ExplorerHost
	Address       string   `json:"address"`
	ReportTags    string   `json:"reportTags,omitempty"`
	MatchedFields []string `json:"matchedFields"`
}

type SearchPage struct {
	Repositories     []SearchRepository `json:"repositories"`
	Query            string             `json:"query"`
	Items            []SearchItem       `json:"items"`
	Hosts            []SearchHost       `json:"hosts"`
	Relationships    []Relationship     `json:"relationships"`
	Next             string             `json:"next"`
	Scanned          int                `json:"scanned"`
	UnsupportedKinds int                `json:"unsupportedKinds"`
	LinksLimited     bool               `json:"linksLimited"`
}

type searchCursor struct {
	Repository       string `json:"repo,omitempty"`
	RepositoriesDone bool   `json:"repod,omitempty"`
	Version          int    `json:"v"`
	QueryHash        string `json:"q"`
	Host             string `json:"h"`
	Resource         string `json:"r"`
	HostsDone        bool   `json:"hd"`
	ResourcesDone    bool   `json:"rd"`
}

func decodeSearchCursor(raw, queryHash string) (searchCursor, error) {
	cursor := searchCursor{Version: 1, QueryHash: queryHash}
	if raw == "" {
		return cursor, nil
	}
	if len(raw) > 1024 {
		return cursor, ErrPage
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return cursor, ErrPage
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	// Initialize separately so omitted fields cannot inherit a valid query hash.
	var parsed searchCursor
	if decoder.Decode(&parsed) != nil || decoder.Decode(&struct{}{}) != io.EOF || parsed.Version != 1 || parsed.QueryHash != queryHash ||
		len(parsed.Host) > 128 || strings.ContainsAny(parsed.Host, "\x00\r\n") ||
		(parsed.Resource != "" && !resourceIDPattern.MatchString(parsed.Resource)) ||
		(parsed.Repository != "" && !validRepositorySearchID(parsed.Repository)) {
		return cursor, ErrPage
	}
	return parsed, nil
}

func validSearchText(text string) bool {
	return len(text) <= 1024 && utf8.ValidString(text) && utf8.RuneCountInString(text) <= 256 &&
		strings.TrimSpace(text) != "" && strings.IndexFunc(text, unicode.IsControl) < 0
}

// Search matches bounded, permission-filtered windows of the stored inventory.
// Continuation advances past every checked record, including nonmatches. There
// is no second index to become stale or retain deleted observations.
func (s *Service) Search(ctx context.Context, actor string, options SearchOptions) (SearchPage, error) {
	page := SearchPage{Query: strings.TrimSpace(options.Query), Items: []SearchItem{}, Hosts: []SearchHost{}, Relationships: []Relationship{}, Repositories: []SearchRepository{}}
	if !validSearchText(options.Query) ||
		options.Limit < 1 || options.Limit > 50 || len(options.ServerID) > 128 || strings.ContainsAny(options.ServerID, "\x00\r\n") {
		return SearchPage{}, ErrPage
	}
	query := parseSearchQuery(page.Query)
	cursor, err := decodeSearchCursor(options.Cursor, hash(options.ServerID+"\x00"+query.text))
	if err != nil {
		return SearchPage{}, err
	}
	checked := map[string]bool{}
	exportChecked := map[string]bool{}
	var repositoryScope repositorySearchScope
	err = s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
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
		selected := map[string]models.Server{}
		hostMatches := map[string][]string{}
		hostTags := map[string]string{}
		if !cursor.HostsDone {
			var hosts []models.Server
			if err := allowed().Select("servers.id", "servers.name", "servers.host", "servers.tags").Where("servers.id>?", cursor.Host).
				Order("servers.id").Limit(searchHostWindow + 1).Find(&hosts).Error; err != nil {
				return err
			}
			for _, host := range hosts {
				checked[host.ID] = true
			}
			tags, tagHosts, err := hostSearchTags(tx, actor, hosts)
			if err != nil {
				return err
			}
			hostTags = tags
			for _, id := range tagHosts {
				exportChecked[id] = true
			}
			processed := 0
			for _, host := range hosts[:min(len(hosts), searchHostWindow)] {
				cursor.Host = host.ID
				processed++
				page.Scanned++
				matches := query.matches([]searchField{{"host name", host.Name, false}, {"registered address", host.Host, true}, {"tag", host.Tags, false}, {"report tag", hostTags[host.ID], false}})
				if len(matches) != 0 {
					selected[host.ID], hostMatches[host.ID] = host, matches
					if len(hostMatches) == options.Limit {
						break
					}
				}
			}
			cursor.HostsDone = processed == len(hosts)
		}
		parents := map[string]bool{}
		if !cursor.ResourcesDone {
			var resources []Resource
			if err := tx.Where("server_id IN (?) AND id>?", allowed().Select("servers.id"), cursor.Resource).
				Order("id").Limit(searchResourceWindow + 1).Find(&resources).Error; err != nil {
				return err
			}
			for _, resource := range resources {
				checked[resource.ServerID] = true
			}
			labels, tagHosts, err := resourceSearchLabels(tx, actor, resources)
			if err != nil {
				return err
			}
			for _, id := range tagHosts {
				exportChecked[id] = true
			}
			processed := 0
			for _, resource := range resources[:min(len(resources), searchResourceWindow)] {
				cursor.Resource = resource.ID
				processed++
				page.Scanned++
				if !searchableKind(resource.Kind) {
					page.UnsupportedKinds++
					continue
				}
				details, err := detailsFor(tx, resource)
				if err != nil {
					return err
				}
				fields := append(resourceSearchFields(resource, details), searchField{"shared label", labels[resource.ID].label, false}, searchField{"report tag", labels[resource.ID].tags, false})
				matches := query.matches(fields)
				if len(matches) != 0 {
					page.Items = append(page.Items, SearchItem{Item: Item{resource, details}, SharedLabel: labels[resource.ID].label, ReportTags: labels[resource.ID].tags, MatchedFields: matches})
					parents[resource.ServerID] = true
					if len(page.Items) == options.Limit {
						break
					}
				}
			}
			cursor.ResourcesDone = processed == len(resources)
		}
		var err error
		page.Repositories, repositoryScope, err = s.searchRepositories(tx, actor, allowed(), query, &cursor, options.Limit, options.ServerID == "")
		if err != nil {
			return err
		}
		page.Scanned += repositoryScope.scanned
		for _, repo := range page.Repositories {
			if repo.ServerID == "" {
				continue
			}
			parents[repo.ServerID] = true
			checked[repo.ServerID] = true
		}
		missing := []string{}
		for id := range parents {
			if _, ok := selected[id]; !ok {
				missing = append(missing, id)
			}
		}
		if len(missing) != 0 {
			var hosts []models.Server
			if err := allowed().Select("servers.id", "servers.name", "servers.host", "servers.tags").Where("servers.id IN ?", missing).Find(&hosts).Error; err != nil {
				return err
			}
			for _, host := range hosts {
				selected[host.ID] = host
			}
		}
		hosts := make([]models.Server, 0, len(selected))
		for _, host := range selected {
			hosts = append(hosts, host)
		}
		metadata, cutoffs, err := explorerHostDetails(tx, hosts)
		if err != nil {
			return err
		}
		for _, host := range metadata {
			matches := hostMatches[host.ID]
			if matches == nil {
				matches = []string{}
			}
			page.Hosts = append(page.Hosts, SearchHost{ExplorerHost: host, Address: selected[host.ID].Host, ReportTags: hostTags[host.ID], MatchedFields: matches})
		}
		nodes := make([]string, 0, len(page.Items))
		for i := range page.Items {
			item := &page.Items[i]
			if item.DataState == "fresh" && item.LastVerifiedAt.Before(cutoffs[item.ServerID]) {
				item.DataState = "stale"
			}
			nodes = append(nodes, item.ID)
		}
		page.Relationships, page.LinksLimited, err = explorerRelationships(tx, allowed(), nodes, cutoffs, 200)
		return err
	})
	if err != nil {
		return SearchPage{}, err
	}
	ids := make([]string, 0, len(checked))
	for id := range checked {
		ids = append(ids, id)
	}
	if err := s.checkExplorerScope(ctx, actor, ids); err != nil {
		return SearchPage{}, err
	}
	if err := s.checkRepositorySearchScope(ctx, actor, repositoryScope); err != nil {
		return SearchPage{}, err
	}
	if err := s.checkSearchExportScope(ctx, actor, exportChecked); err != nil {
		return SearchPage{}, err
	}
	if !cursor.HostsDone || !cursor.ResourcesDone || !cursor.RepositoriesDone {
		data, err := json.Marshal(cursor)
		if err != nil {
			return SearchPage{}, err
		}
		page.Next = base64.RawURLEncoding.EncodeToString(data)
	}
	sort.Slice(page.Hosts, func(i, j int) bool { return page.Hosts[i].ID < page.Hosts[j].ID })
	return page, nil
}
