package inventory

import (
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

const documentContextLinkLimit = 100

type DocumentContext struct {
	Scope         string         `json:"scope"`
	Resources     []Item         `json:"resources"`
	Relationships []Relationship `json:"relationships"`
	Limited       bool           `json:"limited"`
}

type documentContextRule struct {
	kind, from, to string
	sources        []string
}

func contextRoot(kind string) (string, []documentContextRule) {
	switch kind {
	case "docker_network":
		return "Containers attached to this observed Docker network and their recorded runtime resources on this host.", []documentContextRule{
			{"attached_to_network", "container", "docker_network", []string{"docker"}},
		}
	case "compose_project":
		return "Containers grouped by their observed Compose project label, with recorded networks, storage, images and ports. Labels do not establish management ownership.", []documentContextRule{
			{"belongs_to_project", "container", "compose_project", []string{"docker"}},
		}
	case "proxy_route":
		return "Configured upstream destinations and on-disk certificate candidates for this route. Backend identity, reachability and certificate deployment are unverified.", []documentContextRule{
			{"uses_configured_upstream", "proxy_route", "proxy_upstream", []string{nginxSource, caddySource}},
			{"has_certificate_candidate", "proxy_route", "tls_certificate", []string{nginxTLSSource, caddyTLSSource}},
		}
	case "interface":
		return "Recorded addresses and routes for this interface, with their configured next-hop addresses. Reachability is unverified.", []documentContextRule{
			{"has_address", "interface", "address", []string{addressSource, pfsenseAddressSource}},
			{"uses_interface", "route", "interface", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}},
		}
	case "gateway_address":
		return "Routes referring to this configured next hop and their recorded interfaces. Router identity and reachability are unverified.", []documentContextRule{
			{"uses_gateway", "route", "gateway_address", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}},
		}
	case "opnsense_appliance":
		return "Interfaces and routes reported by this appliance, plus enabled inventory sources for DNS, DHCP and configured firewall rules.", []documentContextRule{
			{"opnsense_has_interface", "opnsense_appliance", "opnsense_interface", []string{opnsenseInterfaceSource}},
			{"opnsense_has_route", "opnsense_appliance", "opnsense_route", []string{opnsenseRouteSource}},
			{"opnsense_configures_dns", "opnsense_appliance", "opnsense_dns_record", []string{opnsenseDNSSource}},
			{"opnsense_reports_dhcp_lease", "opnsense_appliance", "opnsense_dhcp_lease", []string{opnsenseKea4Source, opnsenseKea6Source, opnsenseDnsmasqSource}},
			{"opnsense_has_configured_rule", "opnsense_appliance", "opnsense_firewall_rule", []string{opnsenseFirewallSource}},
		}
	case "opnsense_interface":
		return "Addresses and active routes the appliance reported for this interface.", []documentContextRule{
			{"opnsense_interface_address", "opnsense_interface", "opnsense_address", []string{opnsenseInterfaceSource}},
			{"opnsense_route_interface", "opnsense_route", "opnsense_interface", []string{opnsenseRouteSource}},
		}
	case "pihole_appliance":
		return "Local address and alias records configured on this Pi-hole.", []documentContextRule{
			{"pihole_configures_dns", "pihole_appliance", "pihole_dns_record", []string{piholeAddressSource, piholeAliasSource}},
		}
	case "pihole_dns_record":
		return "Local alias targets with a recorded match in this Pi-hole configuration.", []documentContextRule{
			{"pihole_alias_target", "pihole_dns_record", "pihole_dns_record", []string{piholeAliasSource}},
		}
	case "adguard_appliance":
		return "DNS rewrites and their enabled state as reported by this AdGuard Home appliance.", []documentContextRule{
			{"adguard_configures_rewrite", "adguard_appliance", "adguard_dns_rewrite", []string{adguardRewriteSource}},
		}
	case "powerdns_appliance":
		return "Explicitly selected zones reported by this PowerDNS Authoritative server.", []documentContextRule{
			{"powerdns_serves_zone", "powerdns_appliance", "powerdns_zone", []string{powerDNSZoneSource}},
		}
	case "powerdns_zone":
		return "Address and alias records configured in this zone.", []documentContextRule{
			{"powerdns_zone_record", "powerdns_zone", "powerdns_dns_record", []string{powerDNSRecordSource}},
		}
	case "tailnet":
		return "Devices listed by this control plane.", []documentContextRule{
			{"tailnet_reports_device", "tailnet", "tailnet_device", []string{Tailscale.source(), Headscale.source()}},
		}
	case "tailnet_client":
		return "Peers visible to this registered client. Reachability is unverified.", []documentContextRule{
			{"tailnet_client_reports_peer", "tailnet_client", "tailnet_peer", []string{tailnetClientSource}},
		}
	}
	return "", nil
}

var contextContainerRules = []documentContextRule{
	{"attached_to_network", "container", "docker_network", []string{"docker"}},
	{"mounts_volume", "container", "docker_volume", []string{"docker"}},
	{"uses_image", "container", "docker_image", []string{"docker"}},
	{"exposes", "container", "port", []string{"docker"}},
	{"belongs_to_project", "container", "compose_project", []string{"docker"}},
}

var contextRouteRules = []documentContextRule{
	{"uses_gateway", "route", "gateway_address", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}},
	{"uses_interface", "route", "interface", []string{routes4Source, routes6Source, pfsenseRoutes4Source, pfsenseRoutes6Source}},
}

// Every endpoint is joined to the authorized report host before filtering or
// limiting. Rules describe recorded relations, never matches on names or IPs.
func documentContextLinks(tx *gorm.DB, server string, nodes []string, rules []documentContextRule, excluded []string, limit int) ([]Relationship, bool, error) {
	clauses, args := []string{}, []any{}
	for _, rule := range rules {
		clauses = append(clauses, "(link.kind=? AND src.kind=? AND dst.kind=? AND link.source IN ?)")
		args = append(args, rule.kind, rule.from, rule.to, rule.sources)
	}
	links := []Relationship{}
	query := tx.Table("inventory_relationships AS link").
		Select("link.*, src.display_name AS source_name, dst.display_name AS target_name").
		Joins("JOIN inventory_resources src ON src.id=link.source_id AND src.server_id=link.server_id").
		Joins("JOIN inventory_resources dst ON dst.id=link.target_id AND dst.server_id=link.server_id").
		Where("link.server_id=? AND (src.id IN ? OR dst.id IN ?)", server, nodes, nodes).
		Where("link.data_state<>'retired' AND src.data_state<>'retired' AND dst.data_state<>'retired'").
		Where("("+strings.Join(clauses, " OR ")+")", args...)
	if len(excluded) > 0 {
		query = query.Where("link.id NOT IN ?", excluded)
	}
	if err := query.Order("link.id").Limit(limit + 1).Scan(&links).Error; err != nil {
		return nil, false, err
	}
	limited := len(links) > limit
	if limited {
		links = links[:limit]
	}
	return links, limited, nil
}

func documentContext(tx *gorm.DB, root Resource, cutoff time.Time) (*DocumentContext, error) {
	scope, rules := contextRoot(root.Kind)
	if rules == nil {
		return nil, nil
	}
	result := &DocumentContext{Scope: scope, Resources: []Item{}, Relationships: []Relationship{}}
	if root.DataState == "retired" {
		result.Scope = "This resource is retired; current related observations are omitted."
		return result, nil
	}
	links, limited, err := documentContextLinks(tx, root.ServerID, []string{root.ID}, rules, nil, documentContextLinkLimit)
	if err != nil {
		return nil, err
	}
	result.Relationships, result.Limited = links, limited
	// Only first-hop container and route nodes can expand, once. In particular,
	// a shared volume/network cannot pull other projects into an app report.
	first := map[string]bool{}
	excluded := []string{}
	for _, link := range links {
		first[link.SourceID] = true
		first[link.TargetID] = true
		excluded = append(excluded, link.ID)
	}
	delete(first, root.ID)
	ids := []string{}
	for id := range first {
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		var members []Resource
		if err := tx.Where("server_id=? AND id IN ? AND data_state<>'retired'", root.ServerID, ids).Find(&members).Error; err != nil {
			return nil, err
		}
		containers, routes := []string{}, []string{}
		for _, member := range members {
			switch member.Kind {
			case "container":
				containers = append(containers, member.ID)
			case "route":
				routes = append(routes, member.ID)
			}
		}
		for _, expansion := range []struct {
			nodes []string
			rules []documentContextRule
		}{{containers, contextContainerRules}, {routes, contextRouteRules}} {
			if len(expansion.nodes) == 0 {
				continue
			}
			more, truncated, err := documentContextLinks(tx, root.ServerID, expansion.nodes, expansion.rules, excluded, documentContextLinkLimit-len(result.Relationships))
			if err != nil {
				return nil, err
			}
			result.Relationships = append(result.Relationships, more...)
			result.Limited = result.Limited || truncated
		}
	}
	ids = ids[:0]
	seen := map[string]bool{root.ID: true}
	for _, link := range result.Relationships {
		for _, id := range []string{link.SourceID, link.TargetID} {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if len(ids) > 0 {
		var resources []Resource
		if err := tx.Where("server_id=? AND id IN ? AND data_state<>'retired'", root.ServerID, ids).Order("kind,display_name,id").Find(&resources).Error; err != nil {
			return nil, err
		}
		for _, resource := range resources {
			if resource.DataState == "fresh" && resource.LastVerifiedAt.Before(cutoff) {
				resource.DataState = "stale"
			}
			details, err := detailsFor(tx, resource)
			if err != nil {
				return nil, err
			}
			result.Resources = append(result.Resources, Item{Resource: resource, Details: details})
		}
	}
	for i := range result.Relationships {
		link := &result.Relationships[i]
		if link.DataState == "fresh" && link.LastVerifiedAt.Before(cutoff) {
			link.DataState = "stale"
		}
	}
	if err := relationshipEvidence(tx, result.Relationships); err != nil {
		return nil, err
	}
	return result, nil
}

func writeDocumentContext(doc *strings.Builder, context *DocumentContext) {
	if context == nil {
		return
	}
	doc.WriteString("\n## Related inventory\n\n")
	doc.WriteString(context.Scope + "\n\n")
	if len(context.Resources) == 0 {
		doc.WriteString("No related resources recorded in this context.\n")
	}
	for _, item := range context.Resources {
		writeDocumentItem(doc, item)
	}
	doc.WriteString("\n### Context relationships\n\n")
	for _, link := range context.Relationships {
		confidence := "unknown"
		if link.Evidence != nil {
			confidence = link.Evidence.Confidence
		}
		fmt.Fprintf(doc, "- %s → %s · %s · %s, %s · evidence %s · recorded %s\n", markdownText(link.SourceName), markdownText(link.TargetName), markdownText(link.Kind), markdownText(link.Source), markdownText(link.DataState), markdownText(confidence), link.LastVerifiedAt.UTC().Format(time.RFC3339))
		if link.Evidence != nil && link.Evidence.Description != "" {
			fmt.Fprintf(doc, "  %s\n", markdownText(link.Evidence.Description))
		}
	}
	if context.Limited {
		fmt.Fprintf(doc, "\nContext is incomplete: this report includes at most %d recorded relationships and two levels of related resources.\n", documentContextLinkLimit)
	}
}
