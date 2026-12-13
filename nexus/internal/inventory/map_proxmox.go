package inventory

import "gorm.io/gorm"

const mapProxmoxRegistrationLimit = 2000

// A UID can survive restores and migrations, so it only contributes a
// candidate when both current observations also report the same registration
// time. Candidates belong to the requested map and never change either record.
func mapProxmoxRegistrations(tx *gorm.DB, allowed *gorm.DB, state func(Resource) (string, error)) (map[string][]MapLink, bool, error) {
	var entries []struct {
		Resource
		GuestUID            string `gorm:"column:guest_uid"`
		GuestRegistrationMS int64  `gorm:"column:guest_registration_ms"`
	}
	if err := tx.Table("inventory_resources AS r").
		Select("r.*, p.guest_uid, p.guest_registration_ms").
		Joins("JOIN inventory_proxmox_resources p ON p.resource_id=r.id").
		Joins("JOIN proxmox_inventory_profiles profile ON profile.server_id=r.server_id").
		Where("r.server_id IN (?) AND r.data_state='fresh' AND r.kind IN ? AND p.guest_uid<>'' AND p.guest_registration_ms>0",
			allowed, []string{"proxmox_qemu", "proxmox_lxc"}).Order("r.id").
		Limit(mapProxmoxRegistrationLimit + 1).Scan(&entries).Error; err != nil {
		return nil, false, err
	}
	if len(entries) > mapProxmoxRegistrationLimit {
		return nil, true, nil
	}
	type registration struct {
		kind, uid string
		time      int64
	}
	groups := map[registration][]Resource{}
	for _, entry := range entries {
		if !validProxmoxRegistration(entry.GuestUID, entry.GuestRegistrationMS) {
			continue
		}
		status, err := state(entry.Resource)
		if err != nil {
			return nil, false, err
		}
		if status == "fresh" {
			key := registration{entry.Kind, entry.GuestUID, entry.GuestRegistrationMS}
			groups[key] = append(groups[key], entry.Resource)
		}
	}
	links := map[string][]MapLink{}
	for _, members := range groups {
		connections := map[string]bool{}
		for _, member := range members {
			connections[member.ServerID] = true
		}
		if len(connections) != len(members) || len(members) < 2 {
			continue
		}
		// One edge per additional connection keeps the group traversable
		// without producing all possible pairs.
		from := members[0]
		for _, to := range members[1:] {
			verified := from.LastVerifiedAt
			if to.LastVerifiedAt.Before(verified) {
				verified = to.LastVerifiedAt
			}
			link := MapLink{From: from.ID, To: to.ID, Kind: "proxmox_registration_match", Source: "proxmox-guest-registration",
				State: "fresh", ProxmoxMatch: true, VerifiedAt: verified}
			links[from.ID] = append(links[from.ID], link)
			links[to.ID] = append(links[to.ID], link)
		}
	}
	return links, false, nil
}
