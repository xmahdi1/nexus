package inventory

import (
	"bytes"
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
	"time"
)

const (
	piholeApplianceSource = "pihole-appliance"
	piholeAddressSource   = "pihole-local-addresses"
	piholeAliasSource     = "pihole-local-aliases"
	maxPiHoleRows         = 1000
	maxPiHoleResponse     = 256 << 10
)

var piholeSources = [...]string{piholeApplianceSource, piholeAddressSource, piholeAliasSource}
var piholeSID = regexp.MustCompile(`^[A-Za-z0-9+/_=-]{16,128}$`)

type PiHoleResource struct {
	Appliance  string  `json:"appliance"`
	DNSName    string  `json:"dnsName,omitempty"`
	RecordType string  `json:"recordType,omitempty"`
	Value      string  `json:"value"`
	TTL        *uint32 `json:"ttl,omitempty"`
}

type piholeResourceRow struct {
	ResourceID string
	PiHoleResource
}

func (piholeResourceRow) TableName() string { return "inventory_pihole_resources" }

type piholeRecord struct {
	PiHoleResource
	Source string
}

func (record piholeRecord) key(appliance string) string {
	return appliance + ":" + record.DNSName + ":" + record.RecordType + ":" + record.Value
}

type piholeObservation struct {
	Revision, Appliance string
	Root                *PiHoleResource
	Records             []piholeRecord
	Complete            map[string]bool
}

func collectPiHole(ctx context.Context, profile piholeProfile, password []byte, dial func(context.Context, string, string) (net.Conn, error)) (obs piholeObservation) {
	obs = piholeObservation{Revision: profile.ID, Appliance: profile.applianceKey(), Complete: map[string]bool{}}
	plain := string(password)
	if !validPiHolePassword(plain) {
		return obs
	}
	client, err := inventoryHTTPSClient(profile.CAPEM, profile.TLSName, profile.endpoint(), dial)
	if err != nil {
		return obs
	}
	defer client.CloseIdleConnections()
	sid, csrf := "", ""
	call := func(ctx context.Context, method, path string, body []byte, out any) bool {
		target := url.URL{Scheme: "https", Host: net.JoinHostPort(profile.TLSName, strconv.Itoa(profile.Port)), Path: path}
		request, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
		if err != nil {
			return false
		}
		if len(body) != 0 {
			request.Header.Set("Content-Type", "application/json")
		}
		if sid != "" {
			request.Header.Set("X-FTL-SID", sid)
		}
		response, err := client.Do(request)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		if out == nil {
			return response.StatusCode == http.StatusNoContent
		}
		if response.StatusCode != http.StatusOK {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, maxPiHoleResponse+1))
		defer clear(data)
		return err == nil && len(data) <= maxPiHoleResponse && json.Unmarshal(data, out) == nil
	}
	var auth struct {
		Session struct {
			Valid    bool
			Validity int
			SID      string
			CSRF     string
		}
	}
	login, err := json.Marshal(struct {
		Password string `json:"password"`
	}{plain})
	if err != nil {
		return obs
	}
	if !call(ctx, http.MethodPost, "/api/auth", login, &auth) ||
		!auth.Session.Valid || auth.Session.Validity <= 0 || !piholeSID.MatchString(auth.Session.SID) {
		clear(login)
		return obs
	}
	clear(login)
	sid, csrf = auth.Session.SID, auth.Session.CSRF
	// Sign out even if inventory is canceled or a read is denied. This can only
	// close the session created by this request on the same verified endpoint.
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		obs.Complete[piholeApplianceSource] = call(cleanupCtx, http.MethodDelete, "/api/auth", nil, nil)
	}()
	obs.Root = &PiHoleResource{Appliance: profile.TLSName, Value: profile.Address}
	lowerPassword, lowerSID, lowerCSRF := strings.ToLower(plain), strings.ToLower(sid), strings.ToLower(csrf)
	sensitive := func(value string) bool {
		lower := strings.ToLower(value)
		return strings.Contains(lower, lowerPassword) || strings.Contains(lower, lowerSID) ||
			(lowerCSRF != "" && strings.Contains(lower, lowerCSRF))
	}
	for _, source := range []struct{ field, kind string }{{"hosts", piholeAddressSource}, {"cnameRecords", piholeAliasSource}} {
		var data struct {
			Config struct {
				DNS map[string][]string
			}
		}
		if !call(ctx, http.MethodGet, "/api/config/dns/"+source.field, nil, &data) {
			continue
		}
		items := data.Config.DNS[source.field]
		if items == nil || len(items) > maxPiHoleRows {
			continue
		}
		records, complete := parsePiHoleRecords(items, source.kind, profile.TLSName, sensitive)
		obs.Records = append(obs.Records, records...)
		obs.Complete[source.kind] = complete
	}
	return obs
}

func parsePiHoleRecords(rows []string, source, appliance string, sensitive func(string) bool) ([]piholeRecord, bool) {
	records := make([]piholeRecord, 0, len(rows))
	complete := true
	for _, row := range rows {
		if len(row) > 1024 || sensitive(row) {
			complete = false
			continue
		}
		row, _, _ = strings.Cut(row, "#")
		if source == piholeAddressSource {
			fields := strings.Fields(row)
			if len(fields) < 2 {
				complete = false
				continue
			}
			address, err := netip.ParseAddr(fields[0])
			if err != nil || address.Zone() != "" || address.Is4In6() {
				complete = false
				continue
			}
			kind := "AAAA"
			if address.Is4() {
				kind = "A"
			}
			for _, field := range fields[1:] {
				name := normalizedInventoryDNSName(field)
				if name == "" {
					complete = false
					continue
				}
				if len(records) == maxPiHoleRows {
					return records, false
				}
				records = append(records, piholeRecord{PiHoleResource{Appliance: appliance, DNSName: name, RecordType: kind, Value: address.String()}, source})
			}
			continue
		}
		aliases, valid := piHoleAliases(row, appliance)
		if !valid {
			complete = false
			continue
		}
		if len(records)+len(aliases) > maxPiHoleRows {
			return records, false
		}
		for _, record := range aliases {
			records = append(records, piholeRecord{record, source})
		}
	}
	return records, complete
}

func piHoleAliases(row, appliance string) ([]PiHoleResource, bool) {
	fields := strings.Split(row, ",")
	if len(fields) < 2 {
		return nil, false
	}
	var ttl *uint32
	if len(fields) > 2 {
		last := strings.TrimSpace(fields[len(fields)-1])
		if last != "" && strings.IndexFunc(last, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			value, err := strconv.ParseUint(last, 10, 32)
			if err != nil {
				return nil, false
			}
			seconds := uint32(value)
			ttl = &seconds
			fields = fields[:len(fields)-1]
		}
	}
	target := normalizedInventoryDNSName(fields[len(fields)-1])
	if target == "" || strings.HasPrefix(target, "*.") {
		return nil, false
	}
	records := make([]PiHoleResource, 0, len(fields)-1)
	for _, field := range fields[:len(fields)-1] {
		name := normalizedInventoryDNSName(field)
		if name == "" {
			return nil, false
		}
		records = append(records, PiHoleResource{Appliance: appliance, DNSName: name, RecordType: "CNAME", Value: target, TTL: ttl})
	}
	return records, true
}

func piholeRelationships(server, host string, obs piholeObservation, put func(string, string, string, string) error) error {
	if obs.Root == nil {
		return nil
	}
	appliance := resourceID(server, "pihole_appliance", obs.Appliance)
	if err := put(host, appliance, "collects_pihole_inventory", piholeApplianceSource); err != nil {
		return err
	}
	byName := map[string]string{}
	for _, record := range obs.Records {
		id := resourceID(server, "pihole_dns_record", record.key(obs.Appliance))
		if prior, found := byName[record.DNSName]; !found || prior == id {
			byName[record.DNSName] = id
		} else {
			byName[record.DNSName] = ""
		}
		if err := put(appliance, id, "pihole_configures_dns", record.Source); err != nil {
			return err
		}
	}
	for _, record := range obs.Records {
		if target := byName[record.Value]; record.RecordType == "CNAME" && target != "" && record.DNSName != record.Value {
			id := resourceID(server, "pihole_dns_record", record.key(obs.Appliance))
			if err := put(id, target, "pihole_alias_target", record.Source); err != nil {
				return err
			}
		}
	}
	return nil
}
