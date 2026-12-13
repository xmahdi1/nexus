package inventory

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const (
	powerDNSZoneSource     = "powerdns-zones"
	powerDNSRecordSource   = "powerdns-records"
	powerDNSServerPath     = "/api/v1/servers/localhost"
	powerDNSZonesPath      = powerDNSServerPath + "/zones"
	maxPowerDNSZones       = 8
	maxPowerDNSRecords     = 2000
	maxPowerDNSZoneRecords = 1000
)

var (
	powerDNSSources = [...]string{powerDNSZoneSource, powerDNSRecordSource}
	powerDNSZoneID  = regexp.MustCompile(`^[A-Za-z0-9._~:-]{1,253}$`)
	powerDNSKey     = regexp.MustCompile(`^[!-~]{1,256}$`)
)

func validPowerDNSKey(value string) bool { return powerDNSKey.MatchString(value) }

func normalizePowerDNSZones(raw []string) ([]string, bool) {
	if len(raw) == 0 || len(raw) > maxPowerDNSZones {
		return nil, false
	}
	zones := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, name := range raw {
		zone := normalizedInventoryDNSName(name)
		if zone == "" || strings.HasPrefix(zone, "*.") || seen[zone] {
			return nil, false
		}
		seen[zone] = true
		zones = append(zones, zone)
	}
	return zones, true
}

type powerDNSResourceRow struct {
	ResourceID string
	DNSResource
	RecordState string
	ZoneName    string
}

func (powerDNSResourceRow) TableName() string { return "inventory_powerdns_resources" }

type powerDNSZone struct {
	ID, Name, Kind string
	RRSets         []struct {
		Name, Type string
		TTL        *uint32
		Records    json.RawMessage
	}
}

type powerDNSZoneResult struct {
	Zone     *DNSResource
	Records  []dnsRecord
	Complete bool
}

func collectPowerDNS(ctx context.Context, profile dnsApplianceProfile, credential []byte, dial func(context.Context, string, string) (net.Conn, error)) dnsApplianceObservation {
	obs := dnsApplianceObservation{Revision: profile.ID, Appliance: profile.applianceKey(), Complete: map[string]bool{}}
	zones, apiKey := profile.selectedZones(), string(credential)
	if len(zones) == 0 || !validPowerDNSKey(apiKey) {
		return obs
	}
	client, err := inventoryHTTPSClient(profile.CAPEM, profile.TLSName, profile.endpoint(), dial)
	if err != nil {
		return obs
	}
	defer client.CloseIdleConnections()
	read := func(path string, query url.Values, value any) bool {
		target := url.URL{Scheme: "https", Host: net.JoinHostPort(profile.TLSName, strconv.Itoa(profile.Port)), Path: path, RawQuery: query.Encode()}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return false
		}
		req.Header.Set("X-API-Key", apiKey)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		const limit = 1 << 20
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		defer clear(body)
		return err == nil && len(body) <= limit && json.Unmarshal(body, value) == nil
	}
	var server struct {
		ID         string
		DaemonType string `json:"daemon_type"`
	}
	if !read(powerDNSServerPath, nil, &server) || server.ID != "localhost" || server.DaemonType != "authoritative" {
		return obs
	}
	lowerKey := strings.ToLower(apiKey)
	containsKey := func(text string) bool {
		lower := strings.ToLower(text)
		return lower == lowerKey || (len(apiKey) >= 8 && strings.Contains(lower, lowerKey))
	}
	results := make([]powerDNSZoneResult, len(zones))
	limit := make(chan struct{}, 4)
	var work sync.WaitGroup
	for i, zone := range zones {
		if containsKey(zone) {
			continue
		}
		work.Go(func() {
			select {
			case limit <- struct{}{}:
				defer func() { <-limit }()
			case <-ctx.Done():
				return
			}
			results[i] = readPowerDNSZone(zone, profile.TLSName, read, containsKey)
		})
	}
	work.Wait()
	zonesComplete, recordsComplete := true, true
	for _, result := range results {
		zonesComplete = zonesComplete && result.Zone != nil
		recordsComplete = recordsComplete && result.Complete
		if result.Zone != nil {
			obs.Zones = append(obs.Zones, *result.Zone)
		}
		remaining := maxPowerDNSRecords - len(obs.Records)
		if len(result.Records) > remaining {
			recordsComplete = false
		}
		obs.Records = append(obs.Records, result.Records[:min(remaining, len(result.Records))]...)
	}
	if len(obs.Zones) != 0 {
		obs.Root = &DNSResource{Appliance: profile.TLSName, Value: profile.Address}
	}
	obs.Complete[powerDNSZoneSource] = zonesComplete
	obs.Complete[powerDNSRecordSource] = recordsComplete
	return obs
}

func readPowerDNSZone(zone, appliance string, read func(string, url.Values, any) bool, containsKey func(string) bool) powerDNSZoneResult {
	var listed []powerDNSZone
	if !read(powerDNSZonesPath, url.Values{"zone": {zone + "."}, "dnssec": {"false"}}, &listed) || len(listed) != 1 {
		return powerDNSZoneResult{}
	}
	entry := listed[0]
	// Use the opaque ID as a single URL segment and verify the returned zone.
	if normalizedInventoryDNSName(entry.Name) != zone || containsKey(entry.ID) || !powerDNSZoneID.MatchString(entry.ID) || entry.ID == "." || entry.ID == ".." {
		return powerDNSZoneResult{}
	}
	kind := "Zone"
	switch entry.Kind {
	case "Native", "Primary", "Secondary", "Master", "Slave", "Producer", "Consumer":
		kind = entry.Kind
	}
	result := powerDNSZoneResult{Zone: &DNSResource{Appliance: appliance, Zone: zone, Value: kind}}
	var details powerDNSZone
	if !read(powerDNSZonesPath+"/"+entry.ID, nil, &details) || details.ID != entry.ID || normalizedInventoryDNSName(details.Name) != zone || details.RRSets == nil {
		return result
	}
	result.Complete = true
	seen := map[string]int{}
	for _, set := range details.RRSets {
		if set.Type != "A" && set.Type != "AAAA" && set.Type != "CNAME" {
			continue
		}
		name := normalizedInventoryDNSName(set.Name)
		if name == "" || (name != zone && !strings.HasSuffix(name, "."+zone)) || containsKey(set.Name) {
			result.Complete = false
			continue
		}
		var records []struct {
			Content  string
			Disabled *bool
		}
		if json.Unmarshal(set.Records, &records) != nil || records == nil {
			result.Complete = false
			continue
		}
		for _, row := range records {
			value := powerDNSRecordValue(set.Type, row.Content)
			if value == "" || containsKey(row.Content) {
				result.Complete = false
				continue
			}
			status := "unknown"
			if row.Disabled != nil {
				enabled := !*row.Disabled
				status = dnsSwitchState(&enabled)
			}
			resource := DNSResource{Appliance: appliance, Zone: zone, DNSName: name, RecordType: set.Type, Value: value, TTL: set.TTL, State: status}
			record := dnsRecord{DNSResource: resource, Source: powerDNSRecordSource}
			key := record.key(zone)
			if index, exists := seen[key]; exists {
				prior := &result.Records[index]
				if prior.State != status || !samePowerDNSTTL(prior.TTL, set.TTL) {
					prior.State, prior.TTL = "unknown", nil
					result.Complete = false
				}
				continue
			}
			if len(result.Records) == maxPowerDNSZoneRecords {
				result.Complete = false
				return result
			}
			seen[key] = len(result.Records)
			result.Records = append(result.Records, record)
		}
	}
	return result
}

func samePowerDNSTTL(a, b *uint32) bool {
	return a == b || (a != nil && b != nil && *a == *b)
}

func powerDNSRecordValue(kind, value string) string {
	if kind == "CNAME" {
		target := normalizedInventoryDNSName(value)
		if strings.HasPrefix(target, "*.") {
			return ""
		}
		return target
	}
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" || ip.Is4() != (kind == "A") {
		return ""
	}
	return ip.String()
}

func powerDNSRelationships(server, host string, obs dnsApplianceObservation, put func(string, string, string, string) error) error {
	if obs.Root == nil {
		return nil
	}
	appliance := resourceID(server, "powerdns_appliance", obs.Appliance)
	if err := put(host, appliance, "collects_powerdns_inventory", powerDNSZoneSource); err != nil {
		return err
	}
	for _, zone := range obs.Zones {
		id := resourceID(server, "powerdns_zone", obs.Appliance+":"+zone.Zone)
		if err := put(appliance, id, "powerdns_serves_zone", powerDNSZoneSource); err != nil {
			return err
		}
	}
	for _, record := range obs.Records {
		zoneKey := obs.Appliance + ":" + record.Zone
		zone := resourceID(server, "powerdns_zone", zoneKey)
		id := resourceID(server, "powerdns_dns_record", record.key(zoneKey))
		if err := put(zone, id, "powerdns_zone_record", powerDNSRecordSource); err != nil {
			return err
		}
	}
	return nil
}
