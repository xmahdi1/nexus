package inventory

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	opnsenseApplianceSource = "opnsense-appliance"
	opnsenseInterfaceSource = "opnsense-interfaces"
	opnsenseRouteSource     = "opnsense-routes"
	opnsenseDNSSource       = "opnsense-unbound"
	maxOPNsenseRows         = 1000
	maxOPNsenseResponse     = 512 << 10
)

var (
	opnsenseSources = [...]string{opnsenseApplianceSource, opnsenseInterfaceSource, opnsenseRouteSource, opnsenseDNSSource, opnsenseKea4Source, opnsenseKea6Source,
		opnsenseFirewallSource, opnsenseDnsmasqSource}
	opnsenseDevice = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	bsdLinkName    = regexp.MustCompile(`^link#[0-9]{1,10}$`)
)

type OPNsenseResource struct {
	Appliance      string     `json:"appliance"`
	Device         string     `json:"device,omitempty"`
	InterfaceName  string     `json:"interfaceName,omitempty"`
	State          string     `json:"state,omitempty"`
	Address        string     `json:"address,omitempty"`
	Destination    string     `json:"destination,omitempty"`
	Gateway        string     `json:"gateway,omitempty"`
	DNSName        string     `json:"dnsName,omitempty"`
	RecordType     string     `json:"recordType,omitempty"`
	LeaseExpiresAt *time.Time `json:"leaseExpiresAt,omitempty"`
}

type opnsenseResourceRow struct {
	ResourceID string
	OPNsenseResource
}

func (opnsenseResourceRow) TableName() string { return "inventory_opnsense_resources" }

type opnsenseFact struct {
	Kind, Key, Name, Source string
	Details                 OPNsenseResource
}

type opnsenseObservation struct {
	Revision, Appliance string
	UnboundDNS          bool
	KeaIPv4, KeaIPv6    bool
	FirewallEnabled     bool
	DnsmasqDHCP         bool
	Facts               []opnsenseFact
	FirewallRules       []OPNsenseFirewallRule
	Complete            map[string]bool
}

func (profile opnsenseProfile) observation() opnsenseObservation {
	return opnsenseObservation{Revision: profile.ID, Appliance: profile.applianceKey(), UnboundDNS: profile.UnboundDNS,
		KeaIPv4: profile.KeaIPv4, KeaIPv6: profile.KeaIPv6, FirewallEnabled: profile.FirewallRules, DnsmasqDHCP: profile.DnsmasqDHCP}
}

func collectOPNsense(ctx context.Context, profile opnsenseProfile, credential []byte, dial func(context.Context, string, string) (net.Conn, error)) opnsenseObservation {
	obs := profile.observation()
	obs.Complete = map[string]bool{}
	key, secret, valid := strings.Cut(string(credential), ":")
	if !valid || !opnsenseCredential.MatchString(key) || !opnsenseCredential.MatchString(secret) {
		return obs
	}
	client, err := inventoryHTTPSClient(profile.CAPEM, profile.TLSName, profile.endpoint(), dial)
	if err != nil {
		return obs
	}
	defer client.CloseIdleConnections()
	var authenticatedResponse bool
	read := func(path string, parse func([]byte, string) bool) bool {
		target := url.URL{Scheme: "https", Host: net.JoinHostPort(profile.TLSName, strconv.Itoa(profile.Port)), Path: path}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return false
		}
		request.SetBasicAuth(key, secret)
		response, err := client.Do(request)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, maxOPNsenseResponse+1))
		defer clear(data)
		if err != nil || len(data) > maxOPNsenseResponse || strings.TrimSpace(string(data)) == "null" ||
			strings.Contains(string(data), key) || strings.Contains(string(data), secret) ||
			strings.Contains(string(data), request.Header.Get("Authorization")[len("Basic "):]) {
			return false
		}
		return parse(data, response.Header.Get("Content-Type"))
	}
	readJSON := func(path string, out any) bool {
		return read(path, func(data []byte, _ string) bool { return json.Unmarshal(data, out) == nil })
	}
	// Inspect decoded fields before any resource, label or report can use them.
	containsCredential := func(values ...string) bool {
		for _, value := range values {
			if strings.Contains(value, key) || strings.Contains(value, secret) {
				return true
			}
		}
		return false
	}
	counts, limited := map[string]int{}, map[string]bool{}
	add := func(kind, nativeKey, name, source string, details OPNsenseResource) {
		if counts[source] == maxOPNsenseRows {
			limited[source] = true
			return
		}
		counts[source]++
		details.Appliance = profile.TLSName
		obs.Facts = append(obs.Facts, opnsenseFact{kind, obs.Appliance + ":" + nativeKey, name, source, details})
	}
	var interfaces opnsenseGrid[opnsenseInterface]
	if readJSON("/api/interfaces/overview/interfaces_info", &interfaces) && interfaces.valid() {
		authenticatedResponse = true
		obs.Complete[opnsenseInterfaceSource] = appendOPNsenseInterfaces(interfaces.Rows, containsCredential, add)
	}
	var routes []opnsenseRoute
	if readJSON("/api/diagnostics/interface/get_routes", &routes) && routes != nil && len(routes) <= maxOPNsenseRows {
		authenticatedResponse = true
		obs.Complete[opnsenseRouteSource] = appendOPNsenseRoutes(routes, containsCredential, add)
	}
	if profile.UnboundDNS {
		var overrides opnsenseGrid[opnsenseOverride]
		if readJSON("/api/unbound/settings/search_host_override", &overrides) && overrides.valid() {
			authenticatedResponse = true
			obs.Complete[opnsenseDNSSource] = appendOPNsenseDNS(overrides.Rows, containsCredential, add)
		}
	}
	for _, family := range []struct {
		enabled bool
		source  string
		path    string
	}{
		{profile.KeaIPv4, opnsenseKea4Source, "/api/kea/leases4/search"},
		{profile.KeaIPv6, opnsenseKea6Source, "/api/kea/leases6/search"},
	} {
		if !family.enabled {
			continue
		}
		var grid opnsenseKeaGrid
		if !readJSON(family.path, &grid) {
			continue
		}
		leases, ok := grid.active(family.source == opnsenseKea4Source, time.Now(), containsCredential)
		if !ok {
			continue
		}
		authenticatedResponse = true
		obs.Complete[family.source] = true
		for _, lease := range leases {
			add("opnsense_dhcp_lease", lease.RecordType+":"+lease.Address, lease.Address, family.source,
				OPNsenseResource{Address: lease.Address, RecordType: lease.RecordType, LeaseExpiresAt: &lease.ExpiresAt})
		}
	}
	if profile.FirewallRules && read(opnsenseFirewallPath, func(data []byte, contentType string) bool {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil || mediaType != "text/csv" {
			return false
		}
		var valid bool
		obs.FirewallRules, valid = parseOPNsenseFirewall(data, profile.TLSName, containsCredential)
		return valid
	}) {
		authenticatedResponse = true
		obs.Complete[opnsenseFirewallSource] = true
	}
	if profile.DnsmasqDHCP {
		var grid opnsenseDnsmasqGrid
		if readJSON("/api/dnsmasq/leases/search", &grid) {
			if leases, valid := grid.active(time.Now(), containsCredential); valid {
				authenticatedResponse = true
				obs.Complete[opnsenseDnsmasqSource] = true
				for _, lease := range leases {
					add("opnsense_dhcp_lease", "dnsmasq:"+lease.Address, lease.Address, opnsenseDnsmasqSource, lease)
				}
			}
		}
	}
	if authenticatedResponse {
		obs.Complete[opnsenseApplianceSource] = true
		add("opnsense_appliance", "", "OPNsense · "+profile.TLSName, opnsenseApplianceSource, OPNsenseResource{Address: profile.Address})
	}
	for source := range limited {
		obs.Complete[source] = false
	}
	return obs
}

type opnsenseGrid[T any] struct {
	Rows  []T
	Total *int
}

func (grid opnsenseGrid[T]) valid() bool {
	return grid.Rows != nil && grid.Total != nil && *grid.Total == len(grid.Rows) && len(grid.Rows) <= maxOPNsenseRows
}

type opnsenseAddress struct {
	Address string `json:"ipaddr"`
}

type opnsenseInterface struct {
	Identifier string
	Device     string
	Status     string
	IPv4       json.RawMessage
	IPv6       json.RawMessage
}

type opnsenseAddFact func(kind, nativeKey, name, source string, details OPNsenseResource)

func appendOPNsenseInterfaces(rows []opnsenseInterface, sensitive func(...string) bool, add opnsenseAddFact) bool {
	complete := true
	seen := map[string]bool{}
	for _, row := range rows {
		// Unassigned devices return a different address representation.
		if row.Identifier == "" {
			continue
		}
		if !opnsenseDevice.MatchString(row.Identifier) || !opnsenseDevice.MatchString(row.Device) || seen[row.Device] ||
			sensitive(row.Identifier, row.Device, row.Status) {
			complete = false
			continue
		}
		seen[row.Device] = true
		state := "unknown"
		switch row.Status {
		case "up", "down", "no carrier":
			state = row.Status
		}
		add("opnsense_interface", row.Device, row.Identifier+" · "+row.Device, opnsenseInterfaceSource,
			OPNsenseResource{Device: row.Device, InterfaceName: row.Identifier, State: state})
		for _, family := range []struct {
			raw json.RawMessage
			v4  bool
		}{{row.IPv4, true}, {row.IPv6, false}} {
			var addresses []opnsenseAddress
			if len(family.raw) != 0 && (json.Unmarshal(family.raw, &addresses) != nil || len(addresses) > 32) {
				complete = false
				continue
			}
			for _, address := range addresses {
				host, length, found := strings.Cut(address.Address, "/")
				ip := opnsenseIP(host, row.Device, family.v4)
				bits, err := strconv.Atoi(length)
				if !found || !ip.IsValid() || err != nil || bits < 0 || bits > ip.BitLen() || sensitive(address.Address) {
					complete = false
					continue
				}
				value := netip.PrefixFrom(ip, bits).String()
				add("opnsense_address", row.Device+":"+value, value, opnsenseInterfaceSource,
					OPNsenseResource{Device: row.Device, InterfaceName: row.Identifier, Address: value})
			}
		}
	}
	return complete
}

type opnsenseRoute struct {
	Proto       string
	Destination string
	Gateway     string
	Device      string `json:"netif"`
}

func appendOPNsenseRoutes(rows []opnsenseRoute, sensitive func(...string) bool, add opnsenseAddFact) bool {
	complete := true
	for _, row := range rows {
		if (row.Proto != "ipv4" && row.Proto != "ipv6") || !opnsenseDevice.MatchString(row.Device) ||
			sensitive(row.Device, row.Destination, row.Gateway) {
			complete = false
			continue
		}
		destination := normalizeOPNsenseDestination(row.Destination, row.Device, row.Proto == "ipv4")
		gateway := normalizeOPNsenseGateway(row.Gateway, row.Device, row.Proto == "ipv4")
		if destination == "" || gateway == "" {
			complete = false
			continue
		}
		add("opnsense_route", row.Device+":"+destination+":"+gateway, destination+" via "+gateway, opnsenseRouteSource,
			OPNsenseResource{Device: row.Device, Destination: destination, Gateway: gateway})
	}
	return complete
}

func normalizeOPNsenseDestination(raw, device string, v4 bool) string {
	if raw == "default" {
		if v4 {
			return "0.0.0.0/0"
		}
		return "::/0"
	}
	address, length, hasLength := strings.Cut(raw, "/")
	if v4 && hasLength {
		// FreeBSD abbreviates some IPv4 networks, for example 192.0.2/24.
		parts := strings.Count(address, ".")
		if parts < 3 {
			address += strings.Repeat(".0", 3-parts)
		}
	}
	ip := opnsenseIP(address, device, v4)
	if !ip.IsValid() {
		return ""
	}
	bits := ip.BitLen()
	if hasLength {
		var err error
		bits, err = strconv.Atoi(length)
		if err != nil || bits < 0 || bits > ip.BitLen() {
			return ""
		}
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

func normalizeOPNsenseGateway(raw, device string, v4 bool) string {
	if addr := opnsenseIP(raw, device, v4); addr.IsValid() {
		return addr.String()
	}
	if bsdLinkName.MatchString(raw) {
		return raw
	}
	if hardware, err := net.ParseMAC(raw); err == nil && len(hardware) == 6 {
		return hardware.String()
	}
	return ""
}

func opnsenseIP(raw, device string, v4 bool) netip.Addr {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Is4() != v4 || ip.Is4In6() || (ip.Zone() != "" && ip.Zone() != device) {
		return netip.Addr{}
	}
	return ip.WithZone("")
}

type opnsenseOverride struct {
	Hostname string
	Domain   string
	Type     string `json:"rr"`
	Server   string
	Enabled  string
}

func appendOPNsenseDNS(rows []opnsenseOverride, sensitive func(...string) bool, add opnsenseAddFact) bool {
	complete := true
	for _, row := range rows {
		// Collect configured address overrides only. TXT content can contain secrets.
		if row.Type != "A" && row.Type != "AAAA" {
			continue
		}
		if row.Enabled == "0" {
			continue
		}
		name := strings.ToLower(row.Domain)
		if row.Hostname != "" {
			name = strings.ToLower(row.Hostname) + "." + name
		}
		name = normalizedInventoryDNSName(name)
		if row.Enabled != "1" || name == "" ||
			sensitive(row.Hostname, row.Domain, row.Server) {
			complete = false
			continue
		}
		for raw := range strings.SplitSeq(row.Server, ",") {
			address := opnsenseIP(strings.TrimSpace(raw), "", row.Type == "A")
			if !address.IsValid() {
				complete = false
				continue
			}
			add("opnsense_dns_record", name+":"+row.Type+":"+address.String(), name+" · "+row.Type, opnsenseDNSSource,
				OPNsenseResource{DNSName: name, RecordType: row.Type, Address: address.String()})
		}
	}
	return complete
}

func opnsenseRelationships(server, host string, obs opnsenseObservation, put func(string, string, string, string) error) error {
	if len(obs.Facts) == 0 {
		return nil
	}
	appliance := resourceID(server, "opnsense_appliance", obs.Appliance+":")
	if err := put(host, appliance, "collects_opnsense_inventory", opnsenseApplianceSource); err != nil {
		return err
	}
	interfaces := map[string]string{}
	for _, fact := range obs.Facts {
		if fact.Kind == "opnsense_interface" {
			interfaces[fact.Details.Device] = resourceID(server, fact.Kind, fact.Key)
		}
	}
	for _, fact := range obs.Facts {
		id := resourceID(server, fact.Kind, fact.Key)
		iface := interfaces[fact.Details.Device]
		var err error
		switch fact.Kind {
		case "opnsense_interface":
			err = put(appliance, id, "opnsense_has_interface", fact.Source)
		case "opnsense_address":
			err = put(iface, id, "opnsense_interface_address", fact.Source)
		case "opnsense_route":
			err = put(appliance, id, "opnsense_has_route", fact.Source)
			if err == nil && iface != "" {
				err = put(id, iface, "opnsense_route_interface", fact.Source)
			}
		case "opnsense_dns_record":
			err = put(appliance, id, "opnsense_configures_dns", fact.Source)
		case "opnsense_dhcp_lease":
			err = put(appliance, id, "opnsense_reports_dhcp_lease", fact.Source)
		}
		if err != nil {
			return err
		}
	}
	for _, rule := range obs.FirewallRules {
		id := resourceID(server, "opnsense_firewall_rule", obs.Appliance+":"+rule.RuleID)
		if err := put(appliance, id, "opnsense_has_configured_rule", opnsenseFirewallSource); err != nil {
			return err
		}
	}
	return nil
}
