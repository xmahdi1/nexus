package inventory

import (
	"encoding/json"
	"net/netip"
	"slices"
)

const (
	neighborSource  = "ip-neighbor"
	neighborCommand = "LC_ALL=C ip -j neigh show"
	maxNeighbors    = 512
)

type NetworkNeighbor struct {
	Address       string `json:"address"`
	InterfaceName string `json:"interfaceName"`
	State         string `json:"state"`
}

func (n NetworkNeighbor) key() string { return n.InterfaceName + " " + n.Address }

type networkNeighborRow struct {
	ResourceID string `gorm:"primaryKey"`
	NetworkNeighbor
}

func (networkNeighborRow) TableName() string { return "inventory_network_neighbors" }

type neighborObservation struct {
	Revision int
	Rows     []NetworkNeighbor
	Complete bool
}

// This reads the kernel cache, whose entries may age out while a device is
// still connected. Resource state describes visibility in the cache.
func parseNeighbors(raw string) ([]NetworkNeighbor, bool) {
	var rows []struct {
		Destination string   `json:"dst"`
		Device      string   `json:"dev"`
		State       []string `json:"state"`
	}
	if len(raw) > 512<<10 || json.Unmarshal([]byte(raw), &rows) != nil || rows == nil || len(rows) > maxNeighbors {
		return nil, false
	}
	result := make([]NetworkNeighbor, 0, len(rows))
	seen := map[string]bool{}
	for _, row := range rows {
		if len(row.State) != 1 || !slices.Contains([]string{"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP"}, row.State[0]) {
			continue
		}
		ip, err := netip.ParseAddr(row.Destination)
		if err != nil || ip.Zone() != "" || !(ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast()) || !networkName.MatchString(row.Device) {
			continue
		}
		neighbor := NetworkNeighbor{ip.Unmap().String(), row.Device, row.State[0]}
		if !seen[neighbor.key()] {
			seen[neighbor.key()] = true
			result = append(result, neighbor)
		}
	}
	return result, true
}
