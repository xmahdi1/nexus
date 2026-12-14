package inventory

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ServiceUnit contains runtime state only, never unit files, environment,
// descriptions or command lines. The fixed show glob observes loaded units, not every
// service installed on disk.
type ServiceUnit struct {
	Unit   string `json:"unit"`
	Load   string `json:"load"`
	Active string `json:"active"`
	Sub    string `json:"sub"`
}
type serviceRow struct {
	ResourceID string `gorm:"primaryKey"`
	ServiceUnit
}

func (serviceRow) TableName() string { return "inventory_services" }

type Relationship struct {
	Evidence       *RelationshipEvidence `gorm:"-" json:"evidence,omitempty"`
	ID             string                `gorm:"primaryKey" json:"id"`
	ServerID       string                `json:"serverId"`
	SourceID       string                `json:"sourceId"`
	TargetID       string                `json:"targetId"`
	Kind           string                `json:"kind"`
	Source         string                `json:"source"`
	LastRunID      string                `json:"lastRunId"`
	FirstSeenAt    time.Time             `json:"firstSeenAt"`
	LastVerifiedAt time.Time             `json:"lastVerifiedAt"`
	DataState      string                `json:"dataState"`
	SourceName     string                `gorm:"->;-:migration" json:"sourceName"`
	TargetName     string                `gorm:"->;-:migration" json:"targetName"`
}

func (Relationship) TableName() string { return "inventory_relationships" }

type RelationshipPage struct {
	Items []Relationship `json:"items"`
	Next  string         `json:"next"`
}
type HistoryPage struct {
	Items []Change `json:"items"`
	Next  string   `json:"next"`
}

var resourceIDPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ErrPage = errors.New("invalid inventory page")

func resourceID(server, kind, key string) string { return hash(server + "\x00" + kind + "\x00" + key) }
func portNaturalKey(p Port) string {
	return p.ContainerID + ":" + p.Protocol + ":" + p.Address + ":" + strconv.Itoa(p.Port) + ":" + strconv.Itoa(p.TargetPort) + ":" + p.Exposure
}

var collectorSources = [...]string{
	"ssh", "docker", "ss", "systemd", addressSource, routes4Source, routes6Source,
	blockDevicesSource, mountsSource, resolversSource, dockerNetworkSource, dockerVolumeSource, dockerImageSource,
	nginxSource, caddySource, nginxTLSSource, caddyTLSSource,
}

func registeredSources(obs Observation) []string {
	base := collectorSources[:]
	if obs.PFSenseRevision != 0 {
		base = pfsenseCollectorSources[:]
		if optional := obs.PFSense.Options.enabled(); len(optional) != 0 {
			base = append(slices.Clone(base), optional...)
		}
	}
	if obs.Proxmox.Profile == "" && obs.Neighbors.Revision == 0 && obs.OPNsense.Revision == "" &&
		obs.PiHole.Revision == "" && obs.AdGuard.Revision == "" && obs.PowerDNS.Revision == "" && len(obs.Tailnets) == 0 {
		return base
	}
	sources := slices.Clone(base)
	if obs.Proxmox.Profile != "" {
		sources = append(sources, proxmoxSources[:]...)
		if obs.Proxmox.Topology {
			sources = append(sources, proxmoxTopologySource)
		}
		if obs.Proxmox.Snapshots {
			sources = append(sources, proxmoxSnapshotSource)
		}
	}
	if obs.Neighbors.Revision != 0 {
		sources = append(sources, neighborSource)
	}
	if obs.OPNsense.Revision != "" {
		sources = append(sources, opnsenseApplianceSource, opnsenseInterfaceSource, opnsenseRouteSource)
		if obs.OPNsense.UnboundDNS {
			sources = append(sources, opnsenseDNSSource)
		}
		if obs.OPNsense.KeaIPv4 {
			sources = append(sources, opnsenseKea4Source)
		}
		if obs.OPNsense.KeaIPv6 {
			sources = append(sources, opnsenseKea6Source)
		}
		if obs.OPNsense.FirewallEnabled {
			sources = append(sources, opnsenseFirewallSource)
		}
		if obs.OPNsense.DnsmasqDHCP {
			sources = append(sources, opnsenseDnsmasqSource)
		}
	}
	if obs.PiHole.Revision != "" {
		sources = append(sources, piholeSources[:]...)
	}
	if obs.AdGuard.Revision != "" {
		sources = append(sources, adguardSources[:]...)
	}
	if obs.PowerDNS.Revision != "" {
		sources = append(sources, powerDNSSources[:]...)
	}
	for _, tailnet := range obs.Tailnets {
		sources = append(sources, tailnet.Source)
	}
	return sources
}

func collectorAvailable(source string, obs Observation) bool {
	switch source {
	case "ssh":
		return obs.HostOK
	case "docker":
		return obs.DockerOK
	case "ss":
		return obs.SocketsOK
	case "systemd":
		return obs.ServicesOK
	case addressSource, pfsenseAddressSource:
		return source == obs.networkAddressSource() && obs.AddressesOK
	case neighborSource:
		return obs.Neighbors.Complete
	case routes4Source, pfsenseRoutes4Source:
		return source == obs.networkRouteSource(4) && obs.Routes4OK
	case routes6Source, pfsenseRoutes6Source:
		return source == obs.networkRouteSource(6) && obs.Routes6OK
	case blockDevicesSource:
		return obs.BlockDevicesOK
	case mountsSource:
		return obs.MountsOK
	case resolversSource:
		return obs.ResolversOK
	case dockerNetworkSource:
		return obs.DockerNetworksOK
	case dockerVolumeSource:
		return obs.DockerVolumesOK
	case dockerImageSource:
		return obs.DockerImagesOK
	case nginxSource:
		return obs.NginxOK
	case caddySource:
		return obs.CaddyOK
	case nginxTLSSource:
		return obs.NginxTLSOK
	case caddyTLSSource:
		return obs.CaddyTLSOK
	case "proxmox-node", "proxmox-qemu", "proxmox-lxc", "proxmox-storage", proxmoxTopologySource, proxmoxSnapshotSource:
		return obs.Proxmox.Complete[source]
	case opnsenseApplianceSource, opnsenseInterfaceSource, opnsenseRouteSource, opnsenseDNSSource, opnsenseKea4Source, opnsenseKea6Source, opnsenseFirewallSource, opnsenseDnsmasqSource:
		return obs.OPNsense.Complete[source]
	case pfsenseDNSSource, pfsenseUnboundSource, pfsenseKea4Source, pfsenseKea6Source, pfsenseFilterSource:
		return obs.PFSense.Complete[source]
	case piholeApplianceSource, piholeAddressSource, piholeAliasSource:
		return obs.PiHole.Complete[source]
	case adguardSettingsSource, adguardRewriteSource:
		return obs.AdGuard.Complete[source]
	case powerDNSZoneSource, powerDNSRecordSource:
		return obs.PowerDNS.Complete[source]
	case Tailscale.source(), Headscale.source(), tailnetClientSource:
		return slices.ContainsFunc(obs.Tailnets, func(tailnet tailnetObservation) bool {
			return tailnet.Source == source && tailnet.Root != nil
		})
	default:
		return false
	}
}
func detailsFor(tx *gorm.DB, r Resource) (any, error) {
	switch r.Kind {
	case "host":
		var row hostRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.Host, err
	case "container":
		var row containerRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return Container{ID: row.EngineID, Name: r.DisplayName, Image: row.Image, State: row.State,
			ImageID: row.ImageID, Health: row.Health, ComposeProject: row.ComposeProject}, err
	case "port":
		var row portRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.Port, err
	case "service":
		var row serviceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.ServiceUnit, err
	case "interface":
		var row interfaceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.NetworkInterface, err
	case "address":
		var row addressRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.NetworkAddress, err
	case "gateway_address":
		var row gatewayRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.GatewayAddress, err
	case "route":
		var row routeRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.NetworkRoute, err
	case "block_device":
		var row blockDeviceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.BlockDevice, err
	case "mount":
		var row mountRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.Mount, err
	case "resolver":
		var row resolverRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.Resolver, err
	case "network_neighbor":
		var row networkNeighborRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.NetworkNeighbor, err
	case "docker_network":
		var row dockerNetworkRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.DockerNetwork, err
	case "docker_volume":
		var row dockerVolumeRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.DockerVolume, err
	case "docker_image":
		var row dockerImageRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.DockerImage, err
	case "compose_project":
		var row composeProjectRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.ComposeProject, err
	case "proxy_route":
		var row proxyRouteRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.ProxyRoute, err
	case "proxy_upstream":
		var row proxyUpstreamRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.ProxyUpstream, err
	case "tls_certificate":
		var row proxyCertificateRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.ProxyCertificate, err
	case "proxmox_node", "proxmox_qemu", "proxmox_lxc", "proxmox_storage", "proxmox_nic", "proxmox_disk", "proxmox_bridge", "proxmox_snapshot":
		var row proxmoxResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.ProxmoxResource, err
	case "opnsense_appliance", "opnsense_interface", "opnsense_address", "opnsense_route", "opnsense_dns_record", "opnsense_dhcp_lease":
		var row opnsenseResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.OPNsenseResource, err
	case "opnsense_firewall_rule":
		var row opnsenseFirewallRuleRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.OPNsenseFirewallRule, err
	case "pfsense_dns_resolver", "pfsense_dns_record", "pfsense_dhcp_lease", "pfsense_active_rule":
		var row pfsenseResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.PFSenseResource, err
	case "pihole_appliance", "pihole_dns_record":
		var row piholeResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.DNSResource, err
	case "adguard_appliance", "adguard_dns_rewrite":
		var row adguardResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		row.State, row.RuleState = row.RewriteState, row.RuleStatus
		return row.DNSResource, err
	case "powerdns_appliance", "powerdns_zone", "powerdns_dns_record":
		var row powerDNSResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		row.State, row.Zone = row.RecordState, row.ZoneName
		return row.DNSResource, err
	case "tailnet", "tailnet_device", "tailnet_client", "tailnet_peer":
		var row tailnetResourceRow
		err := tx.First(&row, "resource_id=?", r.ID).Error
		return row.TailnetResource, err
	default:
		return nil, errors.New("unsupported inventory kind")
	}
}
func summary(name string, details any) (string, error) {
	raw, err := json.Marshal(struct {
		Name    string `json:"name"`
		Details any    `json:"details"`
	}{name, details})
	if err != nil {
		return "", err
	}
	if len(raw) > 8192 {
		return "", errors.New("inventory summary too large")
	}
	return string(raw), nil
}
func hydrateChanges(changes []Change) {
	for i := range changes {
		if changes[i].BeforeJSON != "" {
			changes[i].Before = json.RawMessage(changes[i].BeforeJSON)
		}
		if changes[i].AfterJSON != "" {
			changes[i].After = json.RawMessage(changes[i].AfterJSON)
		}
	}
}
func (s *Service) persistRelationships(tx *gorm.DB, run Run, obs Observation, now time.Time) error {
	host := resourceID(run.ServerID, "host", "registered-host")
	put := func(from, to, kind, source string) error {
		id := hash(run.ServerID + "\x00" + from + "\x00" + kind + "\x00" + to)
		row := Relationship{ID: id, ServerID: run.ServerID, SourceID: from, TargetID: to, Kind: kind, Source: source, LastRunID: run.ID, FirstSeenAt: now, LastVerifiedAt: now, DataState: "fresh"}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"last_verified_at", "data_state", "last_run_id", "source"})}).Create(&row).Error
	}
	containers := map[string]bool{}
	if obs.DockerOK {
		for _, c := range obs.Containers {
			containers[c.ID] = true
			if err := put(host, resourceID(run.ServerID, "container", c.ID), "runs", "docker"); err != nil {
				return err
			}
		}
	}
	if obs.ServicesOK {
		for _, unit := range obs.Services {
			if err := put(host, resourceID(run.ServerID, "service", unit.Unit), "manages", "systemd"); err != nil {
				return err
			}
		}
	}
	for _, p := range obs.Ports {
		port := resourceID(run.ServerID, "port", portNaturalKey(p))
		if p.Exposure == "listener" && obs.SocketsOK {
			if err := put(host, port, "listens", "ss"); err != nil {
				return err
			}
		}
		if p.Exposure != "listener" && obs.DockerOK && containers[p.ContainerID] {
			if err := put(resourceID(run.ServerID, "container", p.ContainerID), port, "exposes", "docker"); err != nil {
				return err
			}
		}
	}
	interfaces := make(map[string]string, len(obs.Interfaces))
	if obs.AddressesOK {
		source := obs.networkAddressSource()
		for _, iface := range obs.Interfaces {
			id := resourceID(run.ServerID, "interface", iface.Name)
			interfaces[iface.Name] = id
			if err := put(host, id, "has_interface", source); err != nil {
				return err
			}
		}
		for _, address := range obs.Addresses {
			if iface := interfaces[address.InterfaceName]; iface != "" {
				if err := put(iface, resourceID(run.ServerID, "address", address.key()), "has_address", source); err != nil {
					return err
				}
			}
		}
	}
	for _, neighbor := range obs.Neighbors.Rows {
		from := interfaces[neighbor.InterfaceName]
		if from == "" {
			from = host
		}
		if err := put(from, resourceID(run.ServerID, "network_neighbor", neighbor.key()), "cached_neighbor", neighborSource); err != nil {
			return err
		}
	}
	for _, route := range obs.Routes {
		source := obs.networkRouteSource(route.Family)
		if !collectorAvailable(source, obs) {
			continue
		}
		id := resourceID(run.ServerID, "route", route.key())
		if err := put(host, id, "has_route", source); err != nil {
			return err
		}
		if iface := interfaces[route.InterfaceName]; iface != "" {
			if err := put(id, iface, "uses_interface", source); err != nil {
				return err
			}
		}
		if gateway, ok := configuredGateway(route); ok {
			if err := put(id, resourceID(run.ServerID, "gateway_address", gateway.key()), "uses_gateway", source); err != nil {
				return err
			}
		}
	}
	devices := make(map[string]string, len(obs.BlockDevices))
	if obs.BlockDevicesOK {
		for _, device := range obs.BlockDevices {
			id := resourceID(run.ServerID, "block_device", device.Name)
			devices[device.DeviceNumber] = id
			if err := put(host, id, "has_device", blockDevicesSource); err != nil {
				return err
			}
		}
	}
	if obs.MountsOK {
		for _, mount := range obs.Mounts {
			id := resourceID(run.ServerID, "mount", mount.key())
			if err := put(host, id, "has_mount", mountsSource); err != nil {
				return err
			}
			if device := devices[mount.DeviceNumber]; device != "" {
				if err := put(id, device, "uses_device", mountsSource); err != nil {
					return err
				}
			}
		}
	}
	if obs.ResolversOK {
		for _, resolver := range obs.Resolvers {
			if err := put(host, resourceID(run.ServerID, "resolver", resolver.Address), "configured_resolver", resolversSource); err != nil {
				return err
			}
		}
	}
	if err := dockerRelationships(run.ServerID, host, obs, put); err != nil {
		return err
	}
	if err := proxyRelationships(run.ServerID, host, obs, put); err != nil {
		return err
	}
	if err := proxmoxRelationships(run.ServerID, host, obs.Proxmox.Resources, put); err != nil {
		return err
	}
	if err := opnsenseRelationships(run.ServerID, host, obs.OPNsense, put); err != nil {
		return err
	}
	for _, fact := range obs.PFSense.Facts {
		id := resourceID(run.ServerID, fact.Kind, fact.Key)
		kind := "pfsense_configured_resolver"
		switch fact.Kind {
		case "pfsense_dns_record":
			kind = "pfsense_generated_dns_record"
		case "pfsense_dhcp_lease":
			kind = "pfsense_reports_lease"
		case "pfsense_active_rule":
			kind = "pfsense_loaded_filter_rule"
		}
		if err := put(host, id, kind, fact.Source); err != nil {
			return err
		}
	}
	if err := piholeRelationships(run.ServerID, host, obs.PiHole, put); err != nil {
		return err
	}
	if err := adguardRelationships(run.ServerID, host, obs.AdGuard, put); err != nil {
		return err
	}
	if err := powerDNSRelationships(run.ServerID, host, obs.PowerDNS, put); err != nil {
		return err
	}
	for _, tailnet := range obs.Tailnets {
		if tailnet.Root == nil {
			continue
		}
		rootKind, deviceKind := tailnet.kinds()
		root := resourceID(run.ServerID, rootKind, tailnet.Key)
		linkKind, deviceLink := "collects_tailnet_inventory", "tailnet_reports_device"
		if tailnet.Source == tailnetClientSource {
			linkKind, deviceLink = "reports_tailnet_client", "tailnet_client_reports_peer"
		}
		if err := put(host, root, linkKind, tailnet.Source); err != nil {
			return err
		}
		for _, device := range tailnet.Devices {
			id := resourceID(run.ServerID, deviceKind, tailnet.Key+":"+device.ID)
			if err := put(root, id, deviceLink, tailnet.Source); err != nil {
				return err
			}
		}
	}
	for _, source := range registeredSources(obs) {
		if collectorAvailable(source, obs) {
			missing := tx.Model(&Relationship{}).Where("server_id=? AND source=? AND data_state='stale'", run.ServerID, source)
			if !obs.AddressesOK {
				missing = missing.Where("kind != ?", "uses_interface")
			}
			if !obs.BlockDevicesOK {
				missing = missing.Where("kind != ?", "uses_device")
			}
			if source == proxmoxTopologySource && !obs.Proxmox.Complete["proxmox-storage"] {
				missing = missing.Where("kind != ?", "configured_proxmox_storage")
			}
			if source == opnsenseRouteSource && !obs.OPNsense.Complete[opnsenseInterfaceSource] {
				missing = missing.Where("kind != ?", "opnsense_route_interface")
			}
			if source == piholeAliasSource && !obs.PiHole.Complete[piholeAddressSource] {
				missing = missing.Where("kind != ?", "pihole_alias_target")
			}
			if source == "docker" {
				if !obs.DockerNetworksOK {
					missing = missing.Where("kind != ?", "attached_to_network")
				}
				if !obs.DockerVolumesOK {
					missing = missing.Where("kind != ?", "mounts_volume")
				}
				if !obs.DockerImagesOK {
					missing = missing.Where("kind != ?", "uses_image")
				}
			}
			if err := missing.Updates(map[string]any{"data_state": "retired", "last_run_id": run.ID}).Error; err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Service) Relationships(actor, server, after string, limit int) (RelationshipPage, error) {
	page := RelationshipPage{Items: []Relationship{}}
	if limit < 1 || limit > 200 || (after != "" && !resourceIDPattern.MatchString(after)) {
		return page, ErrPage
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !authorization.New(tx).All(actor, server, "inventory.read") {
			return authorization.ErrDenied
		}
		err := tx.Table("inventory_relationships AS link").Select("link.*, src.display_name AS source_name, dst.display_name AS target_name").Joins("JOIN inventory_resources src ON src.id=link.source_id AND src.server_id=link.server_id").Joins("JOIN inventory_resources dst ON dst.id=link.target_id AND dst.server_id=link.server_id").Where("link.server_id=? AND link.id>?", server, after).Order("link.id").Limit(limit + 1).Scan(&page.Items).Error
		if err != nil {
			return err
		}
		if len(page.Items) > limit {
			page.Items = page.Items[:limit]
			page.Next = page.Items[len(page.Items)-1].ID
		}
		cutoff, err := freshnessCutoff(tx, server)
		if err != nil {
			return err
		}
		for i := range page.Items {
			if page.Items[i].DataState == "fresh" && page.Items[i].LastVerifiedAt.Before(cutoff) {
				page.Items[i].DataState = "stale"
			}
		}
		return nil
	})
	return page, err
}
func (s *Service) History(actor, server, resource, before string, limit int) (HistoryPage, error) {
	page := HistoryPage{Items: []Change{}}
	var cursor uint64
	if before != "" {
		var err error
		cursor, err = strconv.ParseUint(before, 10, 64)
		if err != nil || cursor == 0 {
			return page, ErrPage
		}
	}
	if limit < 1 || limit > 100 || (resource != "" && !resourceIDPattern.MatchString(resource)) {
		return page, ErrPage
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !authorization.New(tx).All(actor, server, "inventory.read") {
			return authorization.ErrDenied
		}
		q := tx.Where("server_id=?", server)
		if resource != "" {
			q = q.Where("resource_id=?", resource)
		}
		if cursor != 0 {
			q = q.Where("id<?", cursor)
		}
		if err := q.Order("id desc").Limit(limit + 1).Find(&page.Items).Error; err != nil {
			return err
		}
		if len(page.Items) > limit {
			page.Items = page.Items[:limit]
			page.Next = strconv.FormatUint(page.Items[len(page.Items)-1].ID, 10)
		}
		hydrateChanges(page.Items)
		return nil
	})
	return page, err
}
