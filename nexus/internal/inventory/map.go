package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

const (
	mapResourceLimit = 100
	mapLinkLimit     = 300
	mapAddressLimit  = 2000
)

type MapOptions struct {
	Depth            int
	FollowIPs        bool
	FollowProxmoxIDs bool
	Report           bool
}

type MapResource struct {
	Resource
	Depth      int    `json:"depth"`
	ServerName string `json:"serverName"`
	Facts      string `json:"facts,omitempty"`
}

type MapLink struct {
	From         string    `json:"from"`
	To           string    `json:"to"`
	Kind         string    `json:"kind"`
	Source       string    `json:"source"`
	State        string    `json:"state"`
	AddressOnly  bool      `json:"addressOnly,omitempty"`
	ProxmoxMatch bool      `json:"proxmoxMatch,omitempty"`
	VerifiedAt   time.Time `json:"verifiedAt"`
}

type InfrastructureMap struct {
	Root           string        `json:"root"`
	Resources      []MapResource `json:"resources"`
	Links          []MapLink     `json:"links"`
	Limited        bool          `json:"limited"`
	AddressLimited bool          `json:"addressLimited"`
	Markdown       string        `json:"markdown,omitempty"`
}

func mapServers(db *gorm.DB, actor string, export bool) *gorm.DB {
	allowed := explorerServers(db, actor)
	if export {
		allowed = allowed.Where("servers.id IN (?)", authorization.New(db).ServerQuery(actor, "inventory.export").Select("servers.id"))
	}
	return allowed
}

func (s *Service) InfrastructureMap(ctx context.Context, actor, server, id string, options MapOptions) (InfrastructureMap, error) {
	result := InfrastructureMap{Root: id, Resources: []MapResource{}, Links: []MapLink{}}
	if options.Depth < 1 || options.Depth > 5 || !resourceIDPattern.MatchString(id) {
		return result, ErrPage
	}
	byID := map[string]MapResource{}
	hostCutoffs := map[string]time.Time{}
	hostNames := map[string]string{}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		policy := authorization.New(tx)
		if !policy.All(actor, server, "servers.read", "inventory.read") ||
			(options.Report && !policy.All(actor, server, "inventory.export")) {
			return authorization.ErrDenied
		}
		allowed := func() *gorm.DB { return mapServers(tx, actor, options.Report).Select("servers.id") }
		var root Resource
		if err := tx.Where("server_id=? AND id=? AND data_state<>'retired'", server, id).Take(&root).Error; err != nil {
			return err
		}
		state := func(resource Resource) (string, error) {
			cutoff, ok := hostCutoffs[resource.ServerID]
			if !ok {
				var err error
				if cutoff, err = freshnessCutoff(tx, resource.ServerID); err != nil {
					return "", err
				}
				hostCutoffs[resource.ServerID] = cutoff
			}
			if resource.DataState == "fresh" && resource.LastVerifiedAt.Before(cutoff) {
				return "stale", nil
			}
			return resource.DataState, nil
		}
		insert := func(resource Resource, depth int) error {
			var err error
			resource.DataState, err = state(resource)
			if err != nil {
				return err
			}
			details, err := detailsFor(tx, resource)
			if err != nil {
				return err
			}
			name, found := hostNames[resource.ServerID]
			if !found {
				var host models.Server
				if err := tx.Select("name").Take(&host, "id=?", resource.ServerID).Error; err != nil {
					return err
				}
				name = host.Name
				hostNames[resource.ServerID] = name
			}
			node := MapResource{Resource: resource, Depth: depth, ServerName: name, Facts: documentFacts(details)}
			byID[resource.ID] = node
			result.Resources = append(result.Resources, node)
			return nil
		}
		if err := insert(root, 0); err != nil {
			return err
		}
		addressLinks := map[string][]MapLink{}
		if options.FollowIPs {
			var err error
			addressLinks, result.AddressLimited, err = mapAddressLinks(tx, allowed(), state)
			if err != nil {
				return err
			}
		}
		var proxmoxLinks map[string][]MapLink
		if options.FollowProxmoxIDs {
			var limited bool
			var err error
			proxmoxLinks, limited, err = mapProxmoxRegistrations(tx, allowed(), state)
			if err != nil {
				return err
			}
			result.Limited = result.Limited || limited
		}
		seenLinks := map[MapLink]bool{}
		frontier := []string{id}
		for depth := 1; len(frontier) != 0 && depth <= options.Depth; depth++ {
			links, truncated, err := mapLocalLinks(tx, allowed(), frontier)
			if err != nil {
				return err
			}
			result.Limited = result.Limited || truncated
			for _, node := range frontier {
				links = append(links, addressLinks[node]...)
				links = append(links, proxmoxLinks[node]...)
			}
			var next []string
			for _, link := range links {
				if seenLinks[link] {
					continue
				}
				if len(result.Links) >= mapLinkLimit {
					result.Limited = true
					break
				}
				other := link.To
				if _, exists := byID[link.To]; exists {
					other = link.From
				}
				if _, exists := byID[other]; !exists {
					if len(result.Resources) >= mapResourceLimit {
						result.Limited = true
						continue
					}
					var resource Resource
					if err := tx.Where("id=? AND server_id IN (?) AND data_state<>'retired'", other, allowed()).Take(&resource).Error; err != nil {
						return err
					}
					if err := insert(resource, depth); err != nil {
						return err
					}
					next = append(next, other)
				}
				seenLinks[link] = true
				result.Links = append(result.Links, link)
			}
			frontier = next
		}
		for i, link := range result.Links {
			from, to := byID[link.From], byID[link.To]
			if from.DataState != "fresh" || to.DataState != "fresh" ||
				(!link.AddressOnly && !link.ProxmoxMatch && link.VerifiedAt.Before(hostCutoffs[from.ServerID])) {
				result.Links[i].State = "stale"
			}
		}
		return nil
	})
	if err != nil {
		return InfrastructureMap{}, err
	}
	scope := map[string]bool{}
	for _, node := range result.Resources {
		scope[node.ServerID] = true
	}
	ids := make([]string, 0, len(scope))
	for id := range scope {
		ids = append(ids, id)
	}
	var count int64
	if err := mapServers(s.DB.WithContext(ctx), actor, options.Report).Where("servers.id IN ?", ids).Count(&count).Error; err != nil {
		return InfrastructureMap{}, err
	}
	if count != int64(len(ids)) || !s.enabledNow(s.DB) {
		return InfrastructureMap{}, authorization.ErrDenied
	}
	if options.Report {
		result.Markdown = renderInfrastructureMap(result, byID, options.Depth)
	}
	return result, nil
}

func mapLocalLinks(tx *gorm.DB, allowed *gorm.DB, frontier []string) ([]MapLink, bool, error) {
	var links []MapLink
	err := tx.Table("inventory_relationships AS link").
		Select("link.source_id AS 'from', link.target_id AS 'to', link.kind, link.source, link.data_state AS state, link.last_verified_at AS verified_at").
		Joins("JOIN inventory_resources src ON src.id=link.source_id AND src.server_id=link.server_id AND src.data_state<>'retired'").
		Joins("JOIN inventory_resources dst ON dst.id=link.target_id AND dst.server_id=link.server_id AND dst.data_state<>'retired'").
		Where("link.data_state<>'retired' AND link.server_id IN (?) AND (link.source_id IN ? OR link.target_id IN ?)", allowed, frontier, frontier).
		Order("CASE WHEN link.data_state='fresh' THEN 0 ELSE 1 END, link.id").
		Limit(mapLinkLimit + 1).Scan(&links).Error
	return links[:min(len(links), mapLinkLimit)], len(links) > mapLinkLimit, err
}

func mapAddressLinks(tx *gorm.DB, allowed *gorm.DB, state func(Resource) (string, error)) (map[string][]MapLink, bool, error) {
	var resources []Resource
	if err := tx.Where("server_id IN (?) AND data_state='fresh' AND kind IN ?", allowed,
		[]string{"address", "gateway_address", "proxy_upstream", "resolver", "network_neighbor", "opnsense_address", "opnsense_dns_record", "pihole_dns_record", "adguard_dns_rewrite", "powerdns_dns_record"}).
		Order("id").Limit(mapAddressLimit + 1).Find(&resources).Error; err != nil {
		return nil, false, err
	}
	if len(resources) > mapAddressLimit {
		return nil, true, nil
	}
	owners := map[netip.Addr][]Resource{}
	references := map[netip.Addr][]Resource{}
	for _, resource := range resources {
		status, err := state(resource)
		if err != nil {
			return nil, false, err
		}
		if status != "fresh" {
			continue
		}
		value, err := detailsFor(tx, resource)
		if err != nil {
			return nil, false, err
		}
		address := ""
		switch fact := value.(type) {
		case NetworkAddress:
			address = fact.Address
		case GatewayAddress:
			address = fact.Address
		case Resolver:
			address = fact.Address
		case NetworkNeighbor:
			address = fact.Address
		case OPNsenseResource:
			address, _, _ = strings.Cut(fact.Address, "/")
		case DNSResource:
			if (fact.RecordType == "A" || fact.RecordType == "AAAA") &&
				(resource.Kind == "pihole_dns_record" || fact.State == "enabled") {
				address = fact.Value
			}
		case ProxyUpstream:
			if parsed, err := url.Parse(fact.Address); err == nil {
				address = parsed.Hostname()
			}
		}
		ip, err := netip.ParseAddr(address)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			continue
		}
		ip = ip.Unmap()
		if resource.Kind == "address" || resource.Kind == "opnsense_address" {
			owners[ip] = append(owners[ip], resource)
		} else {
			references[ip] = append(references[ip], resource)
		}
	}
	links := make(map[string][]MapLink)
	for ip, destinations := range owners {
		if len(destinations) != 1 {
			continue
		}
		dst := destinations[0]
		for _, src := range references[ip] {
			if src.ServerID == dst.ServerID {
				continue
			}
			verified := src.LastVerifiedAt
			if dst.LastVerifiedAt.Before(verified) {
				verified = dst.LastVerifiedAt
			}
			link := MapLink{From: src.ID, To: dst.ID, Kind: "address_match", Source: src.Source + " + " + dst.Source, State: "fresh", AddressOnly: true, VerifiedAt: verified}
			links[src.ID] = append(links[src.ID], link)
			links[dst.ID] = append(links[dst.ID], link)
		}
	}
	return links, false, nil
}

func renderInfrastructureMap(result InfrastructureMap, nodes map[string]MapResource, depth int) string {
	var doc strings.Builder
	fmt.Fprintf(&doc, "# Infrastructure map for %s\n\nUp to %d relationship hops from the selected resource. Address matches are candidates and do not establish reachability.\n\n", markdownText(nodes[result.Root].DisplayName), depth)
	for _, link := range result.Links {
		if link.ProxmoxMatch {
			doc.WriteString("Proxmox registration matches share a guest UID and registration time. Review each connection's record.\n\n")
			break
		}
	}
	if result.Limited || result.AddressLimited {
		doc.WriteString("The map hit a collection limit. Some connections may be absent.\n\n")
	}
	doc.WriteString("## Resources\n\n")
	for _, node := range result.Resources {
		fmt.Fprintf(&doc, "- %s · %s · %s · %s (%s, %s)", markdownText(node.DisplayName), markdownText(node.ServerName),
			markdownText(node.Kind), markdownText(node.DataState), markdownText(node.Source), node.LastVerifiedAt.UTC().Format(time.RFC3339))
		if node.Facts != "" {
			fmt.Fprintf(&doc, " · %s", markdownText(node.Facts))
		}
		doc.WriteByte('\n')
	}
	doc.WriteString("\n## Connections\n\n")
	for _, link := range result.Links {
		fmt.Fprintf(&doc, "- %s → %s · %s · %s (%s)\n", markdownText(nodes[link.From].DisplayName),
			markdownText(nodes[link.To].DisplayName), markdownText(link.Kind), markdownText(link.State), markdownText(link.Source))
	}
	return doc.String()
}
