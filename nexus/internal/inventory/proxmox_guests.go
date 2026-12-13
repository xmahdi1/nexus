package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

type proxmoxGuestDetails struct {
	slots         []ProxmoxResource
	configRead    bool
	snapshots     []ProxmoxResource
	snapshotsRead bool
}

// Both optional sources share the same deadline and worker limit. Reading
// configuration and snapshots for each guest gives both sources a chance to
// report data when a large cluster reaches its collection deadline.
func readProxmoxGuestDetails(ctx context.Context, result *proxmoxObservation, read func(string, string, any) bool, hasCredential func(string) bool) {
	var guests []ProxmoxResource
	for _, resource := range result.Resources {
		if resource.ObjectType == "qemu" || resource.ObjectType == "lxc" {
			guests = append(guests, resource)
		}
	}
	details := make([]proxmoxGuestDetails, len(guests))
	workers := min(4, len(guests))
	var group sync.WaitGroup
	for offset := range workers {
		group.Go(func() {
			for i := offset; i < len(guests) && ctx.Err() == nil; i += workers {
				guest := guests[i]
				path := fmt.Sprintf("nodes/%s/%s/%d/", guest.Node, guest.ObjectType, guest.GuestID)
				config := &details[i]
				if result.Topology {
					var fields map[string]json.RawMessage
					if read(path+"config", "current=1", &fields) && fields != nil {
						config.slots, config.configRead = proxmoxGuestSlots(guest, fields, hasCredential)
					}
					for _, field := range fields {
						clear(field)
					}
				}
				if result.Snapshots && ctx.Err() == nil {
					var rows []proxmoxSnapshotRow
					if read(path+"snapshot", "", &rows) && rows != nil {
						config.snapshots, config.snapshotsRead = proxmoxGuestSnapshots(guest, rows, hasCredential)
					}
				}
			}
		})
	}
	group.Wait()

	if result.Topology {
		appendProxmoxTopology(result, details)
	}
	if result.Snapshots {
		appendProxmoxSnapshots(result, details)
	}
}
