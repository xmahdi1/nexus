package inventory

import (
	"net/netip"
	"time"
)

const opnsenseDnsmasqSource = "opnsense-dnsmasq-dhcp"

type opnsenseDnsmasqLease struct {
	Address string
	Expire  *int64
}

type opnsenseDnsmasqGrid struct {
	opnsenseGrid[opnsenseDnsmasqLease]
	Current, RowCount int
}

func (grid opnsenseDnsmasqGrid) active(now time.Time, sensitive func(...string) bool) ([]OPNsenseResource, bool) {
	// An empty response can also mean the lease file could not be collected.
	if !grid.valid() || len(grid.Rows) == 0 || grid.Current != 1 || grid.RowCount != len(grid.Rows) {
		return nil, false
	}
	var leases []OPNsenseResource
	seen := make(map[netip.Addr]bool, len(grid.Rows))
	for _, row := range grid.Rows {
		if row.Expire == nil || *row.Expire < 0 || *row.Expire > maxLeaseExpiry {
			return nil, false
		}
		if *row.Expire != 0 && *row.Expire <= now.Unix() {
			continue
		}
		address, err := netip.ParseAddr(row.Address)
		if err != nil || address.Zone() != "" || !address.IsGlobalUnicast() || address.Is4In6() || seen[address] || sensitive(row.Address) {
			return nil, false
		}
		seen[address] = true
		lease := OPNsenseResource{Address: address.String(), RecordType: "IPv6 address"}
		if address.Is4() {
			lease.RecordType = "IPv4 address"
		}
		if *row.Expire == 0 {
			lease.State = "No fixed expiry"
		} else {
			expiresAt := time.Unix(*row.Expire, 0).UTC()
			lease.LeaseExpiresAt = &expiresAt
		}
		leases = append(leases, lease)
	}
	return leases, true
}
