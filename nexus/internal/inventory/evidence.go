package inventory

import (
	"slices"
	"time"

	"gorm.io/gorm"
)

// Provenance contains collection metadata only: no actor, raw output or warning text.
type RelationshipEvidence struct {
	Confidence  string           `json:"confidence"`
	Description string           `json:"description,omitempty"`
	Run         *RelationshipRun `json:"run,omitempty"`
}

type RelationshipRun struct {
	ID           string     `json:"id"`
	Status       string     `json:"status"`
	StartedAt    time.Time  `json:"startedAt"`
	FinishedAt   *time.Time `json:"finishedAt"`
	SourceStatus string     `json:"sourceStatus,omitempty"`
	CollectedAt  *time.Time `json:"collectedAt,omitempty"`
}

// Call only after both endpoints have been joined to the authorized host. Match
// provenance on host AND run; a foreign run ID must never disclose its metadata.
func relationshipEvidence(tx *gorm.DB, links []Relationship) error {
	if len(links) == 0 {
		return nil
	}
	ids := []string{}
	hosts := []string{}
	for _, link := range links {
		ids = append(ids, link.LastRunID)
		hosts = append(hosts, link.ServerID)
	}
	var runs []Run
	if err := tx.Select("id", "server_id", "status", "started_at", "finished_at").Where("id IN ? AND server_id IN ?", ids, hosts).Find(&runs).Error; err != nil {
		return err
	}
	byRun := map[string]Run{}
	for _, run := range runs {
		byRun[run.ServerID+"\x00"+run.ID] = run
	}
	var sources []SourceResult
	if err := tx.Where("run_id IN ? AND server_id IN ?", ids, hosts).Find(&sources).Error; err != nil {
		return err
	}
	bySource := map[string]SourceResult{}
	for _, source := range sources {
		bySource[source.ServerID+"\x00"+source.RunID+"\x00"+source.Source] = source
	}
	for i := range links {
		link := &links[i]
		link.Evidence = &RelationshipEvidence{Confidence: "unknown"}
		switch link.Kind {
		case "uses_gateway":
			link.Evidence.Description = "Configured next-hop address; router identity and reachability are unverified."
		case "uses_configured_upstream":
			link.Evidence.Description = "Configured proxy destination; backend identity and reachability are unverified."
		case "cached_neighbor":
			link.Evidence.Description = "Address in the kernel neighbor cache. The entry may outlive the connection."
		case "has_proxmox_nic", "configured_proxmox_bridge", "references_proxmox_bridge":
			link.Evidence.Description = "Configured in Proxmox. Guest reachability and physical connections are unverified."
		case "has_proxmox_disk", "configured_proxmox_storage":
			link.Evidence.Description = "Configured in Proxmox. Storage contents and availability are unverified."
		case "has_proxmox_snapshot", "proxmox_snapshot_parent":
			link.Evidence.Description = "Snapshot and ancestry reported by the Proxmox API."
		case "collects_opnsense_inventory":
			link.Evidence.Description = "Nexus reads this appliance through the registered SSH host."
		case "opnsense_has_interface", "opnsense_interface_address", "opnsense_has_route", "opnsense_route_interface":
			link.Evidence.Description = "Reported by the appliance API. The link describes the collected interface or route."
		case "opnsense_configures_dns":
			link.Evidence.Description = "Configured Unbound address override. DNS responses were not queried."
		case "opnsense_reports_dhcp_lease":
			link.Evidence.Description = "Lease reported by the configured DHCP source. Client identity and reachability are unverified."
		case "opnsense_has_configured_rule":
			link.Evidence.Description = "Configured OPNsense firewall rule. The running packet filter is unverified."
		case "pfsense_configured_resolver":
			link.Evidence.Description = "Configured resolver from the pfSense host. DNS responses were not queried."
		case "pfsense_reports_lease":
			link.Evidence.Description = "Lease reported by Kea. Client identity and reachability are unverified."
		case "pfsense_loaded_filter_rule":
			link.Evidence.Description = "Top-level rule reported by the running packet filter. Reachability is unverified."
		case "collects_pihole_inventory":
			link.Evidence.Description = "Nexus reads this Pi-hole through the registered SSH host."
		case "pihole_configures_dns", "pihole_alias_target":
			link.Evidence.Description = "Configured Pi-hole record. DNS responses were not queried."
		case "collects_adguard_inventory":
			link.Evidence.Description = "Nexus reads this AdGuard Home appliance through the registered SSH host."
		case "adguard_configures_rewrite":
			link.Evidence.Description = "Configured rewrite reported by AdGuard Home."
		case "collects_powerdns_inventory":
			link.Evidence.Description = "Nexus reads this PowerDNS appliance through the registered SSH host."
		case "powerdns_serves_zone", "powerdns_zone_record":
			link.Evidence.Description = "Configured zone or record reported by PowerDNS Authoritative."
		case "collects_tailnet_inventory":
			link.Evidence.Description = "Nexus reads this tailnet through the registered SSH gateway."
		case "tailnet_reports_device":
			link.Evidence.Description = "The control plane listed this device. Peer visibility and reachability are unverified."
		case "reports_tailnet_client":
			link.Evidence.Description = "Client status reported by this registered host."
		case "tailnet_client_reports_peer":
			link.Evidence.Description = "The registered client listed this peer. Reachability is unverified."
		}
		run, ok := byRun[link.ServerID+"\x00"+link.LastRunID]
		if !ok {
			link.LastRunID = ""
			continue
		}
		evidence := &RelationshipRun{ID: run.ID, Status: run.Status, StartedAt: run.StartedAt, FinishedAt: run.FinishedAt}
		link.Evidence.Run = evidence
		if slices.Contains(collectorSources[:], link.Source) || slices.Contains(pfsenseCollectorSources[:], link.Source) || slices.Contains(proxmoxSources[:], link.Source) ||
			slices.Contains(opnsenseSources[:], link.Source) || slices.Contains(piholeSources[:], link.Source) ||
			slices.Contains(adguardSources[:], link.Source) || slices.Contains(powerDNSSources[:], link.Source) || link.Source == neighborSource ||
			link.Source == proxmoxTopologySource || link.Source == proxmoxSnapshotSource || link.Source == pfsenseDNSSource ||
			link.Source == pfsenseUnboundSource || link.Source == pfsenseKea4Source || link.Source == pfsenseKea6Source || link.Source == pfsenseFilterSource ||
			link.Source == Tailscale.source() || link.Source == Headscale.source() || link.Source == tailnetClientSource {
			if source, ok := bySource[link.ServerID+"\x00"+run.ID+"\x00"+link.Source]; ok {
				evidence.SourceStatus = source.Status
				evidence.CollectedAt = &source.CollectedAt
				if source.Status == "ok" {
					link.Evidence.Confidence = "observed"
				}
			}
		}
	}
	return nil
}
