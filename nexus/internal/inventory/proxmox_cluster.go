package inventory

import (
	"encoding/json"
	"fmt"
	"slices"
)

type proxmoxClusterRow struct {
	Type       string          `json:"type"`
	Node       string          `json:"node"`
	Name       string          `json:"name"`
	State      string          `json:"status"`
	GuestID    int             `json:"vmid"`
	CPUs       int             `json:"maxcpu"`
	Memory     int64           `json:"maxmem"`
	Capacity   int64           `json:"maxdisk"`
	Used       int64           `json:"disk"`
	Storage    string          `json:"storage"`
	Driver     string          `json:"plugintype"`
	Shared     int             `json:"shared"`
	Template   int             `json:"template"`
	UID        json.RawMessage `json:"uid"`
	Registered json.RawMessage `json:"rtime"`
}

// Only import the typed, permission-filtered index. Node or guest names never
// become new SSH targets, API paths, or credentials.
func readProxmoxCluster(result *proxmoxObservation, read func(string, string, any) bool, hasCredential func(string) bool) {
	for _, query := range []struct {
		filter string
		kinds  []string
	}{
		{"node", []string{"node"}},
		{"vm", []string{"qemu", "lxc"}},
		{"storage", []string{"storage"}},
	} {
		var rows []proxmoxClusterRow
		if !read("cluster/resources", "type="+query.filter, &rows) || rows == nil || len(rows) > maxProxmoxRows {
			continue
		}
		complete := true
		seen := map[string]bool{}
		for _, row := range rows {
			resource, ok := row.resource()
			key := resource.source() + "/" + resource.key()
			if !ok || !slices.Contains(query.kinds, row.Type) || seen[key] || hasCredential(row.Name) ||
				hasCredential(row.Node) || hasCredential(row.Storage) || hasCredential(row.Driver) {
				complete = false
				continue
			}
			seen[key] = true
			result.Resources = append(result.Resources, resource)
		}
		for _, kind := range query.kinds {
			result.Complete["proxmox-"+kind] = complete
		}
	}
}

func (row proxmoxClusterRow) resource() (ProxmoxResource, bool) {
	r := ProxmoxResource{Node: row.Node, ObjectType: row.Type, State: row.State}
	if !proxmoxNode.MatchString(row.Node) || row.CPUs < 0 || row.CPUs > 65536 || row.Memory < 0 || row.Capacity < 0 || row.Used < 0 {
		return r, false
	}
	switch row.Type {
	case "node":
		r.Name, r.CPUs, r.MemoryBytes = row.Node, row.CPUs, row.Memory
		return r, slices.Contains([]string{"online", "offline", "unknown"}, row.State)
	case "qemu", "lxc":
		if row.GuestID < 100 || row.GuestID > 999999999 || len(row.Name) > 256 ||
			!slices.Contains([]string{"running", "stopped", "paused", "unknown", "suspended"}, row.State) {
			return r, false
		}
		r.Name = clean(row.Name)
		if r.Name == "" {
			r.Name = fmt.Sprintf("Guest %d", row.GuestID)
		}
		r.GuestID, r.CPUs, r.MemoryBytes, r.CapacityBytes = row.GuestID, row.CPUs, row.Memory, row.Capacity
		r.readRegistration(row.UID, row.Registered)
		if row.Template == 1 {
			r.State = "template"
		}
		return r, true
	case "storage":
		r.Name, r.Driver, r.Shared = row.Storage, row.Driver, row.Shared == 1
		r.CapacityBytes, r.UsedBytes = row.Capacity, row.Used
		return r, proxmoxStorageID.MatchString(row.Storage) && (row.Driver == "" || proxmoxNode.MatchString(row.Driver)) &&
			slices.Contains([]string{"available", "unknown"}, row.State)
	}
	return r, false
}
