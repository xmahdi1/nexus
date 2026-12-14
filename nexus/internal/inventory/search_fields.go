package inventory

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type searchField struct {
	name, value string
	network     bool
}

type searchQuery struct {
	text   string
	addr   netip.Addr
	prefix netip.Prefix
}

func parseSearchQuery(text string) searchQuery {
	q := searchQuery{text: strings.ToLower(text)}
	q.addr, _ = netip.ParseAddr(text)
	q.addr = q.addr.Unmap()
	q.prefix, _ = netip.ParsePrefix(text)
	if q.prefix.IsValid() {
		q.prefix = searchPrefix(q.prefix)
	}
	return q
}

func searchPrefix(prefix netip.Prefix) netip.Prefix {
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
	}
	return prefix.Masked()
}

func (q searchQuery) matches(fields []searchField) []string {
	matches := []string{}
	seen := map[string]bool{}
	for _, field := range fields {
		matched := strings.Contains(strings.ToLower(field.value), q.text)
		if field.network && (q.addr.IsValid() || q.prefix.IsValid()) {
			matched = false
			if addr, err := netip.ParseAddr(field.value); err == nil {
				addr = addr.WithZone("").Unmap()
				matched = (q.addr.IsValid() && q.addr.WithZone("") == addr) || (q.prefix.IsValid() && q.prefix.Contains(addr))
			} else if prefix, err := netip.ParsePrefix(field.value); err == nil {
				prefix = searchPrefix(prefix)
				matched = (q.addr.IsValid() && prefix.Contains(q.addr.WithZone(""))) || (q.prefix.IsValid() && prefix.Overlaps(q.prefix))
			}
		}
		if matched && !seen[field.name] {
			seen[field.name] = true
			matches = append(matches, field.name)
		}
	}
	return matches
}

// Only canonical fields from the existing allowlisted observations are searched.
// Never serialize whole models: future fields may contain credentials or raw output.
func resourceSearchFields(resource Resource, details any) []searchField {
	fields := []searchField{{"name", resource.DisplayName, false}, {"kind", resource.Kind, false}}
	text := func(name string, values ...string) {
		for _, value := range values {
			fields = append(fields, searchField{name, value, false})
		}
	}
	ip := func(name, value string) { fields = append(fields, searchField{name, value, true}) }
	port := func(name string, value int) {
		if value > 0 {
			text(name, strconv.Itoa(value))
		}
	}
	switch row := details.(type) {
	case Host:
		text("hostname", row.Hostname)
		text("operating system", row.OS)
	case Container:
		text("container", row.ID, row.Name)
		text("image", row.Image, row.ImageID)
		text("Compose project", row.ComposeProject)
	case Port:
		ip("address", row.Address)
		port("port", row.Port)
		port("target port", row.TargetPort)
		text("protocol", row.Protocol)
	case ServiceUnit:
		text("service", row.Unit)
	case NetworkInterface:
		text("interface", row.Name)
	case NetworkAddress:
		ip("address", row.Address)
		text("interface", row.InterfaceName)
	case NetworkNeighbor:
		ip("neighbor", row.Address)
		text("interface", row.InterfaceName)
		text("cache state", row.State)
	case GatewayAddress:
		ip("gateway", row.Address)
		text("interface", row.InterfaceName)
		text("route family", strconv.Itoa(row.RouteFamily))
	case NetworkRoute:
		ip("destination", row.Destination)
		ip("gateway", row.Gateway)
		text("interface", row.InterfaceName)
		text("destination zone", row.DestinationZone)
	case BlockDevice:
		text("device", row.Name, row.DeviceNumber)
		text("device type", row.Type)
	case Mount:
		text("mount", row.Target)
		text("filesystem", row.FilesystemType)
		text("device", row.DeviceNumber)
	case Resolver:
		ip("resolver", row.Address)
	case DockerNetwork:
		text("Docker network", row.Name, row.ID)
		text("driver", row.Driver)
	case DockerVolume:
		text("Docker volume", row.Name)
		text("driver", row.Driver)
	case DockerImage:
		text("image", row.ID)
		text("image reference", row.References...)
	case ComposeProject:
		text("Compose project", row.Name)
	case ProxyRoute:
		ip("domain", row.Host)
		text("path", row.Path)
		port("port", row.Port)
		for _, upstream := range row.Upstreams {
			text("upstream", upstream)
			host := upstream
			if parsed, err := url.Parse(upstream); err == nil && parsed.Hostname() != "" {
				host = parsed.Hostname()
			} else if parsed, _, err := net.SplitHostPort(upstream); err == nil {
				host = parsed
			}
			ip("upstream address", host)
		}
	case ProxyUpstream:
		text("proxy engine", row.Engine)
		text("upstream", row.Address)
		if parsed, err := url.Parse(row.Address); err == nil {
			ip("upstream address", parsed.Hostname())
			text("upstream port", parsed.Port())
		}
	case ProxyCertificate:
		ip("domain", row.Host)
		port("port", row.Port)
		text("certificate fingerprint", row.FingerprintSHA256)
	case OPNsenseResource:
		text("OPNsense appliance", row.Appliance)
		text("interface", row.InterfaceName, row.Device)
		if resource.Kind == "opnsense_dhcp_lease" {
			text("lease type", row.RecordType)
		} else {
			text("DNS name", row.DNSName, row.RecordType)
		}
		ip("address", row.Address)
		ip("route destination", row.Destination)
		ip("gateway", row.Gateway)
	case OPNsenseFirewallRule:
		text("OPNsense appliance", row.Appliance)
		text("rule ID", row.RuleID)
		text("rule action", row.Action)
		text("protocol", row.Protocol)
		for interfaceName := range strings.SplitSeq(row.Interfaces, ",") {
			text("interface", interfaceName)
		}
		for network := range strings.SplitSeq(row.SourceNetwork, ",") {
			ip("source network", network)
		}
		for network := range strings.SplitSeq(row.DestinationNetwork, ",") {
			ip("destination network", network)
		}
	case PFSenseResource:
		ip("address", row.Address)
		text("record type", row.RecordType)
		text("rule action", row.Action)
		text("interface", row.Interfaces)
		text("protocol", row.Protocol)
		text("rule tracker", row.Tracker)
		text("source selector", row.SourceNetwork)
		text("destination selector", row.DestinationNetwork)
	case TailnetResource:
		text("provider", row.Provider)
		text("network", row.Network)
		text("DNS name", row.DNSName)
		text("status", row.Status)
		text("approval", row.Approval)
		for _, tag := range row.Tags {
			text("tag", tag)
		}
		for _, address := range row.Addresses {
			ip("tailnet address", address)
		}
	case DNSResource:
		appliance := "Pi-hole appliance"
		switch {
		case strings.HasPrefix(resource.Kind, "adguard_"):
			appliance = "AdGuard Home appliance"
		case strings.HasPrefix(resource.Kind, "powerdns_"):
			appliance = "PowerDNS appliance"
		}
		text(appliance, row.Appliance)
		text("DNS name", row.DNSName, row.RecordType)
		switch resource.Kind {
		case "powerdns_dns_record":
			text("DNS zone", row.Zone)
			text("record state", row.State)
		case "adguard_dns_rewrite":
			text("rewrite state", row.State, row.RuleState)
		}
		if strings.HasPrefix(row.RecordType, "CNAME") {
			text("DNS target", row.Value)
		} else if resource.Kind != "powerdns_zone" {
			ip("DNS address", row.Value)
		}
	case ProxmoxResource:
		text("Proxmox node", row.Node)
		text("Proxmox name", row.Name)
		text("Proxmox type", row.ObjectType, row.Driver)
		text("Proxmox slot", row.Slot)
		text("Proxmox configured target", row.Target)
		text("Proxmox snapshot parent", row.SnapshotParent)
		text("Proxmox guest UID", row.GuestUID)
		if row.VLAN != 0 {
			text("Proxmox VLAN", strconv.Itoa(row.VLAN))
		}
		if row.GuestID != 0 {
			text("Proxmox guest ID", strconv.Itoa(row.GuestID))
		}
	}
	return fields
}

func searchableKind(kind string) bool {
	switch kind {
	case "host", "container", "port", "service", "interface", "address", "route", "gateway_address", "block_device", "mount", "resolver", "network_neighbor", "docker_network", "docker_volume", "docker_image", "compose_project", "proxy_route", "proxy_upstream", "tls_certificate", "proxmox_node", "proxmox_qemu", "proxmox_lxc", "proxmox_storage", "proxmox_nic", "proxmox_disk", "proxmox_bridge", "proxmox_snapshot",
		"opnsense_appliance", "opnsense_interface", "opnsense_address", "opnsense_route", "opnsense_dns_record", "opnsense_dhcp_lease", "opnsense_firewall_rule",
		"pfsense_dns_resolver", "pfsense_dns_record", "pfsense_dhcp_lease", "pfsense_active_rule",
		"pihole_appliance", "pihole_dns_record", "adguard_appliance", "adguard_dns_rewrite",
		"powerdns_appliance", "powerdns_zone", "powerdns_dns_record",
		"tailnet", "tailnet_device", "tailnet_client", "tailnet_peer":
		return true
	default:
		return false
	}
}
