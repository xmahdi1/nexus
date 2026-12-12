package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	proxmoxTopologySource = "proxmox-guest-config"
	maxProxmoxAttachments = 1024
	maxProxmoxGuestSlots  = 64
)

var (
	proxmoxNIC       = regexp.MustCompile(`^net[0-9]{1,2}$`)
	proxmoxVMDrive   = regexp.MustCompile(`^(?:(?:scsi|virtio|sata|ide)[0-9]{1,2}|efidisk0|tpmstate0)$`)
	proxmoxCTVolume  = regexp.MustCompile(`^(?:rootfs|mp[0-9]{1,3})$`)
	proxmoxBridge    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
	proxmoxStorageID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	proxmoxVolumeID  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,383}$`)
)

// Proxmox returns full property strings. Keep the slot, bridge or datastore
// name and VLAN. Other fields, including volume paths and MACs, stay out of
// the inventory and its reports.
func proxmoxGuestSlots(guest ProxmoxResource, config map[string]json.RawMessage, hasCredential func(string) bool) ([]ProxmoxResource, bool) {
	keys := []string{}
	for slot := range config {
		if proxmoxNIC.MatchString(slot) ||
			(guest.ObjectType == "qemu" && proxmoxVMDrive.MatchString(slot)) ||
			(guest.ObjectType == "lxc" && proxmoxCTVolume.MatchString(slot)) {
			keys = append(keys, slot)
		}
	}
	slices.Sort(keys)
	complete := len(keys) <= maxProxmoxGuestSlots
	var slots []ProxmoxResource
	for _, slot := range keys[:min(len(keys), maxProxmoxGuestSlots)] {
		var value string
		if err := json.Unmarshal(config[slot], &value); err != nil || len(value) == 0 || len(value) > 4096 ||
			strings.ContainsAny(value, "\x00\r\n") || hasCredential(value) {
			complete = false
			continue
		}
		resource := ProxmoxResource{
			Node: guest.Node, GuestID: guest.GuestID, GuestType: guest.ObjectType, Slot: slot, Name: slot, State: "configured",
		}
		if proxmoxNIC.MatchString(slot) {
			resource.ObjectType = "nic"
			var bridgeSeen, vlanSeen, valid bool
			valid = true
			for option := range strings.SplitSeq(value, ",") {
				key, setting, _ := strings.Cut(option, "=")
				switch key {
				case "bridge":
					valid = valid && !bridgeSeen && proxmoxBridge.MatchString(setting)
					bridgeSeen = true
					resource.Target = setting
				case "tag":
					tag, err := strconv.Atoi(setting)
					valid = valid && !vlanSeen && err == nil && tag >= 1 && tag <= 4094
					vlanSeen = true
					resource.VLAN = tag
				}
			}
			if !valid {
				complete = false
				continue
			}
		} else {
			resource.ObjectType = "disk"
			options := strings.Split(value, ",")
			if slices.Contains(options, "media=cdrom") {
				continue
			}
			volume := ""
			if !strings.Contains(options[0], "=") {
				volume = options[0]
			}
			valid := true
			for _, option := range options {
				key, setting, _ := strings.Cut(option, "=")
				if (guest.ObjectType == "qemu" && key == "file") || (guest.ObjectType == "lxc" && key == "volume") {
					valid = valid && volume == "" && setting != ""
					volume = setting
				}
			}
			if !valid {
				complete = false
				continue
			}
			storage, identifier, found := strings.Cut(volume, ":")
			if !found || !proxmoxStorageID.MatchString(storage) || !proxmoxVolumeID.MatchString(identifier) {
				// Bind mounts, host devices and empty drives have no named pool.
				continue
			}
			resource.Target = storage
		}
		slots = append(slots, resource)
	}
	return slots, complete
}

func readProxmoxTopology(ctx context.Context, result *proxmoxObservation, read func(string, string, any) bool, hasCredential func(string) bool) {
	var guests []ProxmoxResource
	for _, resource := range result.Resources {
		if resource.ObjectType == "qemu" || resource.ObjectType == "lxc" {
			guests = append(guests, resource)
		}
	}
	type configResult struct {
		slots    []ProxmoxResource
		complete bool
	}
	configs := make([]configResult, len(guests))
	workers := min(4, len(guests))
	var group sync.WaitGroup
	for offset := range workers {
		group.Go(func() {
			for i := offset; i < len(guests) && ctx.Err() == nil; i += workers {
				guest := guests[i]
				path := fmt.Sprintf("nodes/%s/%s/%d/config", guest.Node, guest.ObjectType, guest.GuestID)
				var fields map[string]json.RawMessage
				if read(path, "current=1", &fields) && fields != nil {
					configs[i].slots, configs[i].complete = proxmoxGuestSlots(guest, fields, hasCredential)
				}
				for _, field := range fields {
					clear(field)
				}
			}
		})
	}
	group.Wait()

	complete := result.Complete["proxmox-qemu"] && result.Complete["proxmox-lxc"]
	bridges := map[string]bool{}
	total := 0
	for _, config := range configs {
		complete = complete && config.complete
		if total+len(config.slots) > maxProxmoxAttachments {
			complete = false
			break
		}
		total += len(config.slots)
		for _, slot := range config.slots {
			result.Resources = append(result.Resources, slot)
			if slot.ObjectType == "nic" && slot.Target != "" {
				bridge := ProxmoxResource{Node: slot.Node, ObjectType: "bridge", Name: slot.Target, State: "configured"}
				if !bridges[bridge.key()] {
					bridges[bridge.key()] = true
					result.Resources = append(result.Resources, bridge)
				}
			}
		}
	}
	result.Complete[proxmoxTopologySource] = complete
}

func proxmoxRelationships(server, host string, resources []ProxmoxResource, put func(string, string, string, string) error) error {
	nodes, storage := map[string]string{}, map[string]string{}
	for _, resource := range resources {
		switch resource.ObjectType {
		case "node":
			nodes[resource.Node] = resourceID(server, "proxmox_node", resource.key())
		case "storage":
			storage[resource.key()] = resourceID(server, "proxmox_storage", resource.key())
		}
	}
	for _, resource := range resources {
		id := resourceID(server, "proxmox_"+resource.ObjectType, resource.key())
		source := resource.source()
		switch resource.ObjectType {
		case "nic", "disk":
			guest := resourceID(server, "proxmox_"+resource.GuestType, strconv.Itoa(resource.GuestID))
			if err := put(guest, id, "has_proxmox_"+resource.ObjectType, source); err != nil {
				return err
			}
			if resource.ObjectType == "nic" && resource.Target != "" {
				bridge := resourceID(server, "proxmox_bridge", resource.Node+" "+resource.Target)
				if err := put(id, bridge, "configured_proxmox_bridge", source); err != nil {
					return err
				}
			}
			if pool := storage[resource.Node+" "+resource.Target]; resource.ObjectType == "disk" && pool != "" {
				if err := put(id, pool, "configured_proxmox_storage", source); err != nil {
					return err
				}
			}
		default:
			from, kind := host, "observed_proxmox"
			if node := nodes[resource.Node]; resource.ObjectType != "node" && node != "" {
				from, kind = node, "contains_proxmox"
			}
			if resource.ObjectType == "bridge" {
				kind = "references_proxmox_bridge"
			}
			if err := put(from, id, kind, source); err != nil {
				return err
			}
		}
	}
	return nil
}
