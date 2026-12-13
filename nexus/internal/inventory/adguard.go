package inventory

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	adguardSettingsSource = "adguard-rewrite-settings"
	adguardRewriteSource  = "adguard-dns-rewrites"
	maxAdGuardRewrites    = 1000
)

var adguardSources = [...]string{adguardSettingsSource, adguardRewriteSource}

type adguardResourceRow struct {
	ResourceID string
	DNSResource
	RewriteState string
	RuleStatus   string
}

func (adguardResourceRow) TableName() string { return "inventory_adguard_resources" }

type adguardRewrite struct {
	Domain, Answer string
	Enabled        *bool
}

func collectAdGuard(ctx context.Context, profile dnsApplianceProfile, credential []byte, dial func(context.Context, string, string) (net.Conn, error)) dnsApplianceObservation {
	obs := dnsApplianceObservation{Revision: profile.ID, Appliance: profile.applianceKey(), Complete: map[string]bool{}}
	username, password, ok := strings.Cut(string(credential), ":")
	if !ok || !validAdGuardLogin(username, password) {
		return obs
	}
	client, err := inventoryHTTPSClient(profile.CAPEM, profile.TLSName, profile.endpoint(), dial)
	if err != nil {
		return obs
	}
	defer client.CloseIdleConnections()
	var basic string
	read := func(path string, value any) bool {
		target := url.URL{Scheme: "https", Host: net.JoinHostPort(profile.TLSName, strconv.Itoa(profile.Port)), Path: path}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return false
		}
		req.SetBasicAuth(username, password)
		basic = strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		const limit = 256 << 10
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		defer clear(data)
		return err == nil && len(data) <= limit && json.Unmarshal(data, value) == nil
	}
	var settings struct{ Enabled *bool }
	globalKnown := read("/control/rewrite/settings", &settings) && settings.Enabled != nil
	if !globalKnown {
		settings.Enabled = nil
	}
	var rows []adguardRewrite
	listKnown := read("/control/rewrite/list", &rows) && rows != nil && len(rows) <= maxAdGuardRewrites
	if !globalKnown && !listKnown {
		return obs
	}
	obs.Root = &DNSResource{Appliance: profile.TLSName, Value: profile.Address, State: dnsSwitchState(settings.Enabled)}
	obs.Complete[adguardSettingsSource] = globalKnown
	if !listKnown {
		return obs
	}
	containsCredential := func(value string) bool {
		lower := strings.ToLower(value)
		return strings.Contains(value, basic) || strings.EqualFold(value, password) || strings.EqualFold(value, username) ||
			(len(password) >= 8 && strings.Contains(lower, strings.ToLower(password)))
	}
	complete := true
	indices := map[string]int{}
	for _, row := range rows {
		if containsCredential(row.Domain) || containsCredential(row.Answer) {
			complete = false
			continue
		}
		record, valid := adguardRecord(row, profile.TLSName, settings.Enabled)
		if !valid {
			complete = false
			continue
		}
		key := record.key(obs.Appliance)
		if index, exists := indices[key]; exists {
			if obs.Records[index].RuleState != record.RuleState {
				obs.Records[index].RuleState = "unknown"
				obs.Records[index].State = dnsRewriteState(settings.Enabled, nil)
				complete = false
			}
			continue
		}
		indices[key] = len(obs.Records)
		obs.Records = append(obs.Records, record)
	}
	obs.Complete[adguardRewriteSource] = complete
	return obs
}

func dnsSwitchState(enabled *bool) string {
	if enabled == nil {
		return "unknown"
	}
	if *enabled {
		return "enabled"
	}
	return "disabled"
}

func dnsRewriteState(global, rule *bool) string {
	if (global != nil && !*global) || (rule != nil && !*rule) {
		return "disabled"
	}
	if global != nil && rule != nil {
		return "enabled"
	}
	return "unknown"
}

func adguardRecord(row adguardRewrite, appliance string, global *bool) (dnsRecord, bool) {
	name := normalizedInventoryDNSName(row.Domain)
	if name == "" {
		return dnsRecord{}, false
	}
	resource := DNSResource{Appliance: appliance, DNSName: name, RuleState: dnsSwitchState(row.Enabled), State: dnsRewriteState(global, row.Enabled)}
	answer := strings.TrimSpace(row.Answer)
	switch {
	case answer == "A" || answer == "AAAA":
		resource.RecordType, resource.Value = answer+" passthrough", "upstream"
	default:
		if address, err := netip.ParseAddr(answer); err == nil {
			if address.Zone() != "" {
				return dnsRecord{}, false
			}
			resource.RecordType, resource.Value = "AAAA", address.String()
			if address.Is4() {
				resource.RecordType = "A"
			}
		} else {
			target := normalizedInventoryDNSName(answer)
			if target == "" || (strings.HasPrefix(target, "*.") && target != name) {
				return dnsRecord{}, false
			}
			resource.RecordType, resource.Value = "CNAME", target
			if target == name {
				resource.RecordType = "CNAME passthrough"
			}
		}
	}
	return dnsRecord{DNSResource: resource, Source: adguardRewriteSource}, true
}

func adguardRelationships(server, host string, obs dnsApplianceObservation, put func(string, string, string, string) error) error {
	if obs.Root == nil {
		return nil
	}
	appliance := resourceID(server, "adguard_appliance", obs.Appliance)
	if err := put(host, appliance, "collects_adguard_inventory", adguardSettingsSource); err != nil {
		return err
	}
	for _, record := range obs.Records {
		id := resourceID(server, "adguard_dns_rewrite", record.key(obs.Appliance))
		if err := put(appliance, id, "adguard_configures_rewrite", record.Source); err != nil {
			return err
		}
	}
	return nil
}
