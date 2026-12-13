package inventory

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
)

const (
	proxmoxSnapshotSource  = "proxmox-snapshot"
	maxProxmoxSnapshots    = 1024
	maxProxmoxPerGuest     = 64
	maxProxmoxSnapshotTime = 253402300799
)

var proxmoxSnapshotName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,62}$`)

// Only inventory metadata is decoded, so provider descriptions, config digests
// and running state never reach inventory, search or exports.
type proxmoxSnapshotRow struct {
	Name   string          `json:"name"`
	Parent string          `json:"parent"`
	Time   json.Number     `json:"snaptime"`
	Memory json.RawMessage `json:"vmstate"`
	State  string          `json:"snapstate"`
}

func proxmoxGuestSnapshots(guest ProxmoxResource, rows []proxmoxSnapshotRow, hasCredential func(string) bool) ([]ProxmoxResource, bool) {
	if len(rows) > maxProxmoxPerGuest+1 {
		return nil, false
	}
	complete, haveCurrent := true, false
	base := ""
	items := map[string]ProxmoxResource{}
	parents := map[string]string{}
	for _, row := range rows {
		validParent := row.Parent == "" || proxmoxSnapshotName.MatchString(row.Parent) && row.Parent != "current" && !hasCredential(row.Parent)
		if row.Name == "current" {
			if haveCurrent || !validParent {
				complete, base = false, ""
			} else {
				base = row.Parent
			}
			haveCurrent = true
			continue
		}
		var timestamp int64
		if row.Time != "" {
			parsed, err := row.Time.Int64()
			if err != nil || parsed < 0 || parsed > maxProxmoxSnapshotTime {
				complete = false
				continue
			}
			timestamp = parsed
		}
		if !proxmoxSnapshotName.MatchString(row.Name) || hasCredential(row.Name) {
			complete = false
			continue
		}
		if _, exists := items[row.Name]; exists {
			return nil, false
		}
		snapshot := ProxmoxResource{Node: guest.Node, ObjectType: "snapshot", Name: row.Name,
			GuestID: guest.GuestID, GuestType: guest.ObjectType, SnapshotTime: timestamp, State: "reported"}
		switch row.State {
		case "":
		case "prepare":
			snapshot.State = "creating"
		case "delete":
			snapshot.State = "deleting"
		default:
			snapshot.State = "transitioning"
		}
		if guest.ObjectType == "qemu" {
			switch string(row.Memory) {
			case "1", "true", `"1"`:
				snapshot.SnapshotMemory = true
			case "", "0", "false", "null", `"0"`:
			default:
				complete = false
			}
		}
		items[row.Name] = snapshot
		if validParent {
			parents[row.Name] = row.Parent
		} else {
			complete = false
		}
	}
	_, baseKnown := items[base]
	complete = complete && haveCurrent && (base == "" || baseKnown)
	resources := make([]ProxmoxResource, 0, len(items))
	for name, resource := range items {
		if parent := parents[name]; parent != "" {
			if proxmoxValidAncestry(parent, parents) {
				resource.SnapshotParent = parent
			} else {
				complete = false
			}
		}
		resource.SnapshotBase = name == base
		resources = append(resources, resource)
	}
	slices.SortFunc(resources, func(a, b ProxmoxResource) int { return cmp.Compare(a.Name, b.Name) })
	return resources, complete
}

func proxmoxValidAncestry(parent string, parents map[string]string) bool {
	for hops := 0; parent != ""; hops++ {
		next, exists := parents[parent]
		if !exists || hops == len(parents) {
			return false
		}
		parent = next
	}
	return true
}

func appendProxmoxSnapshots(result *proxmoxObservation, details []proxmoxGuestDetails) {
	complete := result.Complete["proxmox-qemu"] && result.Complete["proxmox-lxc"]
	total := 0
	for _, guest := range details {
		complete = complete && guest.snapshotsRead
		if total+len(guest.snapshots) > maxProxmoxSnapshots {
			complete = false
			break
		}
		total += len(guest.snapshots)
		result.Resources = append(result.Resources, guest.snapshots...)
	}
	result.Complete[proxmoxSnapshotSource] = complete
}
