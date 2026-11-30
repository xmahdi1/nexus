package inventory

import (
	"fmt"
	"net/netip"
)

// GatewayAddress describes a route's configured next hop, not a discovered
// router device, verified physical link or reachability observation.
type GatewayAddress struct {
	InterfaceName string `json:"interfaceName"`
	Address       string `json:"address"`
	RouteFamily   int    `json:"routeFamily"`
}

func (g GatewayAddress) key() string {
	// Link-local addresses can repeat on different interfaces. Route families
	// also have independent collectors and must retain their own lifecycle.
	return fmt.Sprintf("%d %s %s", g.RouteFamily, g.InterfaceName, g.Address)
}

func (g GatewayAddress) name() string {
	iface := g.InterfaceName
	if iface == "" {
		iface = "unknown interface"
	}
	return fmt.Sprintf("%s via %s (IPv%d route)", g.Address, iface, g.RouteFamily)
}

func configuredGateway(route NetworkRoute) (GatewayAddress, bool) {
	ip, err := netip.ParseAddr(route.Gateway)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || (route.Family != 4 && route.Family != 6) || (route.InterfaceName != "" && !networkName.MatchString(route.InterfaceName)) {
		return GatewayAddress{}, false
	}
	return GatewayAddress{InterfaceName: route.InterfaceName, Address: ip.String(), RouteFamily: route.Family}, true
}

type gatewayRow struct {
	ResourceID string `gorm:"primaryKey"`
	GatewayAddress
}

func (gatewayRow) TableName() string { return "inventory_gateway_addresses" }
