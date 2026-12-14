package inventory

import (
	"net/netip"
	"time"
)

const (
	opnsenseKea4Source = "opnsense-kea-ipv4"
	opnsenseKea6Source = "opnsense-kea-ipv6"
	maxLeaseExpiry     = 253402300799 // Last second representable in year 9999.
)

type keaLease struct {
	Address      string
	Type         string
	PrefixLength *int `json:"prefix_len"`
	Expire       *int64
	State        *int
}

type opnsenseKeaGrid struct {
	opnsenseGrid[keaLease]
	Current  int
	RowCount int
	Stats    struct{ Total int }
}

type keaLeaseFact struct {
	Address, RecordType string
	ExpiresAt           time.Time
}

func (grid opnsenseKeaGrid) active(v4 bool, now time.Time, sensitive func(...string) bool) ([]keaLeaseFact, bool) {
	// The OPNsense backend returns the same empty grid when a lease read fails.
	// Only a complete, nonempty reply can confirm the family snapshot.
	if !grid.valid() || len(grid.Rows) == 0 || grid.Current != 1 || grid.RowCount != len(grid.Rows) || grid.Stats.Total != len(grid.Rows) {
		return nil, false
	}
	return normalizeKeaLeases(grid.Rows, v4, now, sensitive)
}

func normalizeKeaLeases(rows []keaLease, v4 bool, now time.Time, sensitive func(...string) bool) ([]keaLeaseFact, bool) {
	var leases []keaLeaseFact
	seen := make(map[[2]string]bool, len(rows))
	for _, value := range rows {
		if value.State == nil || *value.State < 0 || *value.State > 3 || value.Expire == nil || *value.Expire < 0 || *value.Expire > maxLeaseExpiry {
			return nil, false
		}
		if *value.State != 0 || *value.Expire <= now.Unix() {
			continue
		}
		ip := opnsenseIP(value.Address, "", v4)
		if !ip.IsGlobalUnicast() || sensitive(value.Address) {
			return nil, false
		}
		expiresAt := time.Unix(*value.Expire, 0).UTC()
		lease := keaLeaseFact{Address: ip.String(), ExpiresAt: expiresAt}
		switch {
		case v4 && value.Type == "":
			lease.RecordType = "IPv4 address"
		case !v4 && value.Type == "IA_NA":
			lease.RecordType = "IPv6 address"
		case !v4 && value.Type == "IA_TA":
			lease.RecordType = "IPv6 temporary address"
		case !v4 && value.Type == "IA_PD":
			if value.PrefixLength == nil || *value.PrefixLength < 1 || *value.PrefixLength > 128 {
				return nil, false
			}
			prefix := netip.PrefixFrom(ip, *value.PrefixLength)
			if prefix != prefix.Masked() {
				return nil, false
			}
			lease.Address = prefix.String()
			lease.RecordType = "IPv6 delegated prefix"
		default:
			return nil, false
		}
		key := [2]string{lease.RecordType, lease.Address}
		if seen[key] {
			return nil, false
		}
		seen[key] = true
		leases = append(leases, lease)
	}
	return leases, true
}
