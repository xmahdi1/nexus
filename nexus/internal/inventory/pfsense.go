package inventory

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	pfsenseAddressSource   = "pfsense-ifconfig"
	pfsenseRoutes4Source   = "pfsense-route-v4"
	pfsenseRoutes6Source   = "pfsense-route-v6"
	pfsenseHostCommand     = `/bin/sh -c '/bin/hostname && /usr/bin/uname -r'`
	pfsenseIdentityCommand = `/bin/sh -c 'test "$(/usr/bin/uname -s)" = FreeBSD && test -x /usr/local/sbin/pfSsh.php && /usr/bin/head -c 64 /etc/version'`
	pfsenseAddressCommand  = "/usr/bin/env LC_ALL=C /sbin/ifconfig -a -f inet:cidr,inet6:cidr"
	pfsenseRoutes4Command  = "/usr/bin/env LC_ALL=C /usr/bin/netstat -rWn -f inet"
	pfsenseRoutes6Command  = "/usr/bin/env LC_ALL=C /usr/bin/netstat -rWn -f inet6"
)

var (
	pfsenseCollectorSources = [...]string{"ssh", pfsenseAddressSource, pfsenseRoutes4Source, pfsenseRoutes6Source}
	pfsenseVersion          = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:-[A-Z0-9][A-Z0-9.-]{0,28})?$`)
	pfsenseInterfaceName    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	pfsenseFlags            = regexp.MustCompile(`^[A-Za-z0-9]{1,24}$`)
)

func collectPFSenseNetwork(ctx context.Context, obs *Observation, read func(context.Context, string) (string, error)) bool {
	raw, err := read(ctx, pfsenseIdentityCommand)
	version := strings.TrimSpace(raw)
	if err != nil || !pfsenseVersion.MatchString(version) {
		return false
	}
	obs.Host.OS = "pfSense " + version
	if raw, err := read(ctx, pfsenseAddressCommand); err == nil {
		if interfaces, addresses, err := parsePFSenseAddresses(raw); err == nil {
			obs.Interfaces, obs.Addresses, obs.AddressesOK = interfaces, addresses, true
		}
	}
	for _, source := range []struct {
		family  int
		command string
		ok      *bool
	}{{4, pfsenseRoutes4Command, &obs.Routes4OK}, {6, pfsenseRoutes6Command, &obs.Routes6OK}} {
		if raw, err := read(ctx, source.command); err == nil {
			if routes, err := parsePFSenseRoutes(raw, source.family); err == nil {
				obs.Routes = append(obs.Routes, routes...)
				*source.ok = true
			}
		}
	}
	return true
}

func parsePFSenseAddresses(raw string) ([]NetworkInterface, []NetworkAddress, error) {
	var interfaces []NetworkInterface
	var addresses []NetworkAddress
	seen := map[string]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			if len(fields) < 4 || !strings.HasSuffix(fields[0], ":") || len(interfaces) >= maxInterfaces {
				return nil, nil, errNetwork
			}
			name := strings.TrimSuffix(fields[0], ":")
			_, flags, parsed := strings.Cut(fields[1], "<")
			mtuIndex := slices.Index(fields, "mtu")
			if !pfsenseInterfaceName.MatchString(name) || seen[name] || !strings.HasPrefix(fields[1], "flags=") ||
				!parsed || !strings.HasSuffix(flags, ">") || mtuIndex < 2 || mtuIndex+1 >= len(fields) {
				return nil, nil, errNetwork
			}
			mtu, err := strconv.ParseUint(fields[mtuIndex+1], 10, 31)
			if err != nil || mtu == 0 {
				return nil, nil, errNetwork
			}
			state := "DOWN"
			if slices.Contains(strings.Split(strings.TrimSuffix(flags, ">"), ","), "UP") {
				state = "UP"
			}
			seen[name] = true
			interfaces = append(interfaces, NetworkInterface{Name: name, MTU: int(mtu), State: state})
			continue
		}
		if fields[0] != "inet" && fields[0] != "inet6" {
			continue
		}
		if len(interfaces) == 0 || len(fields) < 2 || len(addresses) >= maxAddresses {
			return nil, nil, errNetwork
		}
		name := interfaces[len(interfaces)-1].Name
		host, bits, hasPrefix := strings.Cut(fields[1], "/")
		if !hasPrefix && fields[0] == "inet6" && len(fields) > 3 && fields[2] == "prefixlen" {
			bits = fields[3]
		}
		address, err := netip.ParseAddr(host)
		length, bitsErr := strconv.Atoi(bits)
		if err != nil || bitsErr != nil || !netip.PrefixFrom(address.WithZone(""), length).IsValid() ||
			address.Is4() != (fields[0] == "inet") || address.Zone() != "" && address.Zone() != name {
			return nil, nil, errNetwork
		}
		scope := "global"
		if address.IsLinkLocalUnicast() {
			scope = "link"
		} else if address.IsLoopback() {
			scope = "host"
		}
		addresses = append(addresses, NetworkAddress{InterfaceName: name, Address: address.WithZone("").String(), PrefixLength: length, Scope: scope})
	}
	if len(interfaces) == 0 {
		return nil, nil, errNetwork
	}
	return interfaces, addresses, nil
}

func parsePFSenseRoutes(raw string, family int) ([]NetworkRoute, error) {
	var routes []NetworkRoute
	marker := "Internet:"
	if family == 6 {
		marker = "Internet6:"
	}
	var table, section, headers bool
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !table && line == "Routing tables" {
			table = true
			continue
		}
		if table && !section && line == marker {
			section = true
			continue
		}
		fields := strings.Fields(line)
		if section && !headers && len(fields) >= 4 && slices.Equal(fields[:3], []string{"Destination", "Gateway", "Flags"}) && slices.Contains(fields[3:], "Netif") {
			headers = true
			continue
		}
		if !headers || len(fields) < 4 || len(fields) > 10 || len(routes) >= maxRoutes || !pfsenseFlags.MatchString(fields[2]) {
			return nil, errNetwork
		}
		route, ok := pfsenseRoute(fields, family)
		if !ok {
			return nil, errNetwork
		}
		if strings.Contains(fields[2], "U") {
			routes = append(routes, route)
		}
	}
	if !table || section && !headers {
		return nil, errNetwork
	}
	return routes, nil
}

func pfsenseRoute(fields []string, family int) (NetworkRoute, bool) {
	route := NetworkRoute{Family: family, Type: "unicast"}
	// The wide display may leave numeric columns blank. The interface is the
	// only named field after Flags, and an unavailable interface prints ---.
	var interfaceField bool
	for _, field := range fields[3:] {
		if _, err := strconv.ParseUint(field, 10, 64); err == nil {
			continue
		}
		if interfaceField || field != "---" && !pfsenseInterfaceName.MatchString(field) {
			return route, false
		}
		interfaceField = true
		if field != "---" {
			route.InterfaceName = field
		}
	}
	if !interfaceField {
		return route, false
	}
	destination := fields[0]
	if host, prefix, scoped := strings.Cut(destination, "%"); scoped {
		device, bits, cidr := strings.Cut(prefix, "/")
		if _, err := strconv.ParseUint(device, 10, 32); family != 6 || err != nil && !pfsenseInterfaceName.MatchString(device) {
			return route, false
		}
		route.DestinationZone = device
		destination = host
		if cidr {
			destination += "/" + bits
		}
	}
	var ok bool
	route.Destination, ok = routeDestination(destination, family)
	if !ok {
		return route, false
	}
	flags := fields[2]
	switch {
	case strings.Contains(flags, "B"):
		route.Type = "blackhole"
	case strings.Contains(flags, "R"):
		route.Type = "unreachable"
	case strings.Contains(flags, "G"):
		gateway, err := netip.ParseAddr(fields[1])
		if err != nil || gateway.Is4() != (family == 4) || gateway.Zone() != "" && gateway.Zone() != route.InterfaceName {
			return route, false
		}
		route.Gateway = gateway.WithZone("").String()
	default:
		if _, err := netip.ParseAddr(fields[1]); err != nil && !bsdLinkName.MatchString(fields[1]) {
			if _, err := net.ParseMAC(fields[1]); err != nil {
				return route, false
			}
		}
	}
	return route, true
}
