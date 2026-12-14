package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	pfsenseDNSSource      = "pfsense-resolvers"
	pfsenseUnboundSource  = "pfsense-unbound-local-data"
	pfsenseKea4Source     = "pfsense-kea-ipv4"
	pfsenseKea6Source     = "pfsense-kea-ipv6"
	pfsenseFilterSource   = "pfsense-active-filter"
	maxPFSenseRecords     = 1000
	pfsenseDNSCommand     = `/usr/bin/env LC_ALL=C /usr/bin/awk '$1 == "nameserver" { if (NF < 2) exit 1; print $2 }' /etc/resolv.conf`
	pfsenseUnboundCommand = `/usr/bin/env LC_ALL=C /usr/bin/awk '$1 == "local-data:" { print }' /var/unbound/host_entries.conf`
	pfsenseKea4Command    = `/usr/bin/printf '%s' '{"command":"lease4-get-all"}' | /usr/bin/nc -w 2 -U /var/run/kea/kea4-ctrl-socket`
	pfsenseKea6Command    = `/usr/bin/printf '%s' '{"command":"lease6-get-all"}' | /usr/bin/nc -w 2 -U /var/run/kea/kea6-ctrl-socket`
	pfsenseFilterCommand  = "/usr/bin/env LC_ALL=C /sbin/pfctl -sr"
)

type PFSenseSources struct {
	DNS     bool `gorm:"column:dns" json:"dns"`
	Unbound bool `gorm:"column:unbound" json:"unbound"`
	KeaIPv4 bool `gorm:"column:kea_ipv4" json:"keaIpv4"`
	KeaIPv6 bool `gorm:"column:kea_ipv6" json:"keaIpv6"`
	Filter  bool `gorm:"column:filter" json:"filter"`
}

type PFSenseResource struct {
	Address            string     `json:"address,omitempty"`
	ExpiresAt          *time.Time `json:"expiresAt,omitempty"`
	Priority           int        `json:"priority,omitempty"`
	RecordType         string     `json:"recordType,omitempty"`
	Action             string     `json:"action,omitempty"`
	Direction          string     `json:"direction,omitempty"`
	Family             string     `json:"family,omitempty"`
	Protocol           string     `json:"protocol,omitempty"`
	Interfaces         string     `json:"interfaces,omitempty"`
	SourceNetwork      string     `json:"sourceNetwork,omitempty"`
	DestinationNetwork string     `json:"destinationNetwork,omitempty"`
	Quick              bool       `json:"quick,omitempty"`
	Log                bool       `json:"log,omitempty"`
	Tracker            string     `json:"tracker,omitempty"`
}

type pfsenseResourceRow struct {
	ResourceID string
	PFSenseResource
}

func (pfsenseResourceRow) TableName() string { return "inventory_pfsense_resources" }

type pfsenseFact struct {
	Kind, Key, Name, Source string
	Details                 PFSenseResource
}

type pfsenseObservation struct {
	Options  PFSenseSources
	Facts    []pfsenseFact
	Complete map[string]bool
}

func (p PFSenseSources) enabled() []string {
	var sources []string
	if p.DNS {
		sources = append(sources, pfsenseDNSSource)
	}
	if p.Unbound {
		sources = append(sources, pfsenseUnboundSource)
	}
	if p.KeaIPv4 {
		sources = append(sources, pfsenseKea4Source)
	}
	if p.KeaIPv6 {
		sources = append(sources, pfsenseKea6Source)
	}
	if p.Filter {
		sources = append(sources, pfsenseFilterSource)
	}
	return sources
}

func collectPFSenseAppliance(ctx context.Context, obs *pfsenseObservation, read func(context.Context, string) (string, error)) {
	obs.Complete = map[string]bool{}
	if obs.Options.DNS {
		if raw, err := read(ctx, pfsenseDNSCommand); err == nil {
			if resolvers, err := parseResolvers(raw); err == nil {
				obs.Complete[pfsenseDNSSource] = true
				for _, resolver := range resolvers {
					obs.Facts = append(obs.Facts, pfsenseFact{"pfsense_dns_resolver", resolver.Address, resolver.Address, pfsenseDNSSource,
						PFSenseResource{Address: resolver.Address, Priority: resolver.Priority}})
				}
			}
		}
	}
	if obs.Options.Unbound {
		if raw, err := read(ctx, pfsenseUnboundCommand); err == nil {
			records, valid := parsePFSenseUnbound(raw)
			obs.Complete[pfsenseUnboundSource] = valid
			obs.Facts = append(obs.Facts, records...)
		}
	}
	for _, family := range []struct {
		enabled, v4     bool
		source, command string
	}{
		{obs.Options.KeaIPv4, true, pfsenseKea4Source, pfsenseKea4Command},
		{obs.Options.KeaIPv6, false, pfsenseKea6Source, pfsenseKea6Command},
	} {
		if !family.enabled {
			continue
		}
		raw, err := read(ctx, family.command)
		if err != nil {
			continue
		}
		leases, valid := pfsenseKeaLeases(raw, family.v4, time.Now())
		obs.Complete[family.source] = valid
		for _, lease := range leases {
			obs.Facts = append(obs.Facts, pfsenseFact{"pfsense_dhcp_lease", lease.RecordType + ":" + lease.Address, lease.Address, family.source,
				PFSenseResource{Address: lease.Address, RecordType: lease.RecordType, ExpiresAt: &lease.ExpiresAt}})
		}
	}
	if obs.Options.Filter {
		if raw, err := read(ctx, pfsenseFilterCommand); err == nil {
			rules, valid := parsePFSenseFilter(raw)
			obs.Complete[pfsenseFilterSource] = valid
			obs.Facts = append(obs.Facts, rules...)
		}
	}
}

func parsePFSenseUnbound(raw string) ([]pfsenseFact, bool) {
	if raw != "" && !strings.HasSuffix(raw, "\n") {
		return nil, false
	}
	var records []pfsenseFact
	seen := map[string]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		if line == "" {
			continue
		}
		body, ok := strings.CutPrefix(line, `local-data: "`)
		if !ok || !strings.HasSuffix(body, `"`) {
			return nil, false
		}
		fields := strings.Fields(strings.TrimSuffix(body, `"`))
		if len(fields) != 3 {
			return nil, false
		}
		name := normalizedInventoryDNSName(fields[0])
		recordType := fields[1]
		address, err := netip.ParseAddr(fields[2])
		if name == "" || err != nil || address.Zone() != "" || address.Is4In6() ||
			(recordType != "A" || !address.Is4()) && (recordType != "AAAA" || !address.Is6()) {
			return nil, false
		}
		key := name + ":" + recordType + ":" + address.String()
		if !seen[key] {
			if len(records) >= maxPFSenseRecords {
				return nil, false
			}
			seen[key] = true
			records = append(records, pfsenseFact{"pfsense_dns_record", key, name, pfsenseUnboundSource,
				PFSenseResource{Address: address.String(), RecordType: recordType}})
		}
	}
	return records, true
}

func pfsenseKeaLeases(raw string, v4 bool, now time.Time) ([]keaLeaseFact, bool) {
	var reply struct {
		Result    *int
		Arguments struct {
			Leases []struct {
				Address               string `json:"ip-address"`
				Type                  string
				PrefixLength          *int   `json:"prefix-len"`
				ValidLifetime         *int64 `json:"valid-lft"`
				ClientLastTransaction *int64 `json:"cltt"`
				State                 *int
			}
		}
	}
	if json.Unmarshal([]byte(raw), &reply) != nil || reply.Result == nil {
		return nil, false
	}
	rows := reply.Arguments.Leases
	if *reply.Result == 3 && len(rows) == 0 {
		return nil, true
	}
	if *reply.Result != 0 || rows == nil || len(rows) > maxPFSenseRecords {
		return nil, false
	}
	leases := make([]keaLease, 0, len(rows))
	for _, row := range rows {
		if row.ValidLifetime == nil || row.ClientLastTransaction == nil || *row.ValidLifetime < 0 ||
			*row.ValidLifetime > maxLeaseExpiry || *row.ClientLastTransaction < 0 || *row.ClientLastTransaction > maxLeaseExpiry-*row.ValidLifetime {
			return nil, false
		}
		expiry := *row.ClientLastTransaction + *row.ValidLifetime
		leases = append(leases, keaLease{Address: row.Address, Type: row.Type, PrefixLength: row.PrefixLength, Expire: &expiry, State: row.State})
	}
	return normalizeKeaLeases(leases, v4, now, func(...string) bool { return false })
}

var pfsenseFilterField = regexp.MustCompile(`^[a-zA-Z0-9._:/%(),{}<>=! -]{1,512}$`)

func parsePFSenseFilter(raw string) ([]pfsenseFact, bool) {
	if raw != "" && !strings.HasSuffix(raw, "\n") {
		return nil, false
	}
	var rules []pfsenseFact
	occurrences := map[string]int{}
	anchorDepth := 0
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		switch {
		case line == "}":
			if anchorDepth == 0 {
				return nil, false
			}
			anchorDepth--
			continue
		case fields[0] == "anchor" && strings.HasSuffix(line, " {"):
			anchorDepth++
			continue
		case anchorDepth > 0:
			continue
		}
		switch fields[0] {
		case "anchor", "scrub":
			// Anchor references and packet normalization are outside the top-level filter snapshot.
			continue
		case "no":
			if len(fields) >= 2 && fields[1] == "scrub" {
				continue
			}
			return nil, false
		case "pass", "block", "match":
		default:
			return nil, false
		}
		if len(rules) >= maxPFSenseRecords {
			return nil, false
		}
		rule, valid := pfsenseFilterRule(line)
		if !valid {
			return nil, false
		}
		ordinal := len(rules) + 1
		// Trackers survive selector changes. Automatically generated rules can lack one.
		key := rule.Tracker
		if key == "" {
			key = hash(strings.Join([]string{rule.Action, rule.Direction, rule.Family,
				rule.Protocol, rule.Interfaces, rule.SourceNetwork, rule.DestinationNetwork,
				strconv.FormatBool(rule.Quick), strconv.FormatBool(rule.Log)}, "\x00"))
		}
		occurrences[key]++
		rules = append(rules, pfsenseFact{
			Kind: "pfsense_active_rule", Key: key + ":" + strconv.Itoa(occurrences[key]),
			Name: fmt.Sprintf("Rule %d · %s", ordinal, rule.Action), Source: pfsenseFilterSource, Details: rule,
		})
	}
	if anchorDepth != 0 {
		return nil, false
	}
	return rules, true
}

func pfsenseFilterRule(line string) (PFSenseResource, bool) {
	tracker := ""
	// The tracker follows any quoted labels and may precede shaping or tagging options.
	if trackerAt := strings.LastIndex(line, " ridentifier "); trackerAt >= 0 {
		id := strings.TrimPrefix(line[trackerAt:], " ridentifier ")
		id, _, _ = strings.Cut(id, " ")
		if _, err := strconv.ParseUint(id, 10, 32); err == nil {
			// A lookalike inside a label is followed by a closing quote.
			if !strings.ContainsRune(line[trackerAt:], '"') {
				tracker = id
			}
		}
	}
	prefix, _, _ := strings.Cut(line, " label ")
	prefix, _, _ = strings.Cut(prefix, " ridentifier ")
	ruleTokens := strings.Fields(prefix)
	if len(ruleTokens) < 2 {
		return PFSenseResource{}, false
	}
	rule := PFSenseResource{Action: ruleTokens[0], Tracker: tracker, SourceNetwork: "any", DestinationNetwork: "any"}
	start := slices.Index(ruleTokens, "from")
	head := ruleTokens
	if start >= 0 {
		head = ruleTokens[:start]
		stop := slices.Index(ruleTokens[start+1:], "to")
		if stop < 0 {
			return rule, false
		}
		from, to := ruleTokens[start+1:start+1+stop], ruleTokens[start+stop+2:]
		rule.SourceNetwork = strings.Join(from, " ")
		end := len(to)
		for index, token := range to {
			if slices.Contains([]string{"flags", "keep", "modulate", "synproxy", "no", "tag", "tagged", "queue", "probability", "rtable", "set", "sloppy", "route-to", "reply-to", "dup-to", "icmp-type", "icmp6-type", "allow-opts", "fragment", "max-mss", "scrub", "nat-to", "rdr-to", "binat-to", "received-on", "user", "group", "tos", "prio", "max-pkt-rate", "max-pkt-size", "state"}, token) {
				end = index
				if token == "received-on" && index > 0 && to[index-1] == "!" {
					end--
				}
				break
			}
		}
		rule.DestinationNetwork = strings.Join(to[:end], " ")
	} else if !slices.Contains(head, "all") {
		return rule, false
	} else {
		head = head[:slices.Index(head, "all")]
	}
	for index := 0; index < len(head); index++ {
		token := head[index]
		switch token {
		case "in", "out":
			rule.Direction = token
		case "inet", "inet6":
			rule.Family = token
		case "quick":
			rule.Quick = true
		case "log":
			rule.Log = true
		case "on", "proto":
			start := index + 1
			if start < len(head) && head[start] == "!" {
				start++
			}
			if start == len(head) {
				return rule, false
			}
			end := start + 1
			if head[start] == "{" {
				close := slices.Index(head[end:], "}")
				if close < 0 {
					return rule, false
				}
				end += close + 1
			}
			value := strings.Join(head[index+1:end], " ")
			if !pfsenseFilterField.MatchString(value) {
				return rule, false
			}
			if token == "on" {
				rule.Interfaces = value
			} else {
				rule.Protocol = value
			}
			index = end - 1
		}
	}
	return rule, pfsenseFilterField.MatchString(rule.SourceNetwork) && pfsenseFilterField.MatchString(rule.DestinationNetwork)
}
