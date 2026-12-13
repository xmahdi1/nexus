package inventory

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	opnsenseFirewallPath   = "/api/firewall/filter/download_rules"
	opnsenseFirewallSource = "opnsense-firewall-rules"
)

var (
	opnsenseRuleID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	opnsenseRuleOperand = regexp.MustCompile(`^[A-Za-z0-9._:/%(),-]{0,512}$`)
)

type OPNsenseFirewallRule struct {
	Appliance          string `json:"appliance"`
	RuleID             string `json:"ruleId"`
	Sequence           int    `json:"sequence"`
	Enabled            bool   `json:"enabled"`
	Quick              bool   `json:"quick"`
	Log                bool   `json:"log"`
	Action             string `json:"action"`
	Direction          string `json:"direction"`
	Family             string `json:"family"`
	Protocol           string `json:"protocol"`
	Interfaces         string `json:"interfaces,omitempty"`
	InterfaceNegated   bool   `json:"interfaceNegated"`
	SourceNetwork      string `json:"sourceNetwork"`
	SourceNegated      bool   `json:"sourceNegated"`
	SourcePort         string `json:"sourcePort,omitempty"`
	DestinationNetwork string `json:"destinationNetwork"`
	DestinationNegated bool   `json:"destinationNegated"`
	DestinationPort    string `json:"destinationPort,omitempty"`
}

func (rule OPNsenseFirewallRule) name() string {
	return fmt.Sprintf("Rule %d · %s", rule.Sequence, rule.Action)
}

type opnsenseFirewallRuleRow struct {
	ResourceID string
	OPNsenseFirewallRule
}

func (opnsenseFirewallRuleRow) TableName() string { return "inventory_opnsense_firewall_rules" }

func parseOPNsenseFirewall(data []byte, appliance string, sensitive func(...string) bool) ([]OPNsenseFirewallRule, bool) {
	// This content-typed export writes zero bytes when no MVC rules exist.
	if len(data) == 0 {
		return nil, true
	}
	if data[len(data)-1] != '\n' {
		return nil, false
	}
	// PHP's optional backslash escape can make quotes ambiguous to an RFC CSV
	// reader. Reject those exports rather than deriving rules from field text.
	backslashes := 0
	for _, char := range data {
		if char == '\\' {
			backslashes++
			continue
		}
		if char == '"' && backslashes%2 != 0 {
			return nil, false
		}
		backslashes = 0
	}
	reader := csv.NewReader(bytes.NewReader(data))
	reader.Comma = ';'
	reader.ReuseRecord = true
	header, err := reader.Read()
	if err != nil {
		return nil, false
	}
	columns := make(map[string]int, len(header))
	for i, column := range header {
		if _, exists := columns[column]; exists {
			return nil, false
		}
		columns[column] = i
	}
	for _, required := range []string{"@uuid", "sequence", "enabled", "quick", "log", "action", "direction", "ipprotocol", "protocol",
		"interface", "interfacenot", "source_net", "source_not", "source_port", "destination_net", "destination_not", "destination_port"} {
		if _, exists := columns[required]; !exists {
			return nil, false
		}
	}
	var rules []OPNsenseFirewallRule
	seen := map[string]bool{}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return rules, len(rules) != 0
		}
		if err != nil || len(rules) >= maxOPNsenseRows {
			return nil, false
		}
		value := func(field string) string { return row[columns[field]] }
		id := value("@uuid")
		if !opnsenseRuleID.MatchString(id) || seen[id] {
			return nil, false
		}
		seen[id] = true
		sequence, err := strconv.Atoi(value("sequence"))
		if err != nil || sequence < 1 || sequence > 999999 {
			return nil, false
		}
		rule := OPNsenseFirewallRule{Appliance: appliance, RuleID: id, Sequence: sequence, Action: value("action"),
			Direction: value("direction"), Family: value("ipprotocol"), Protocol: value("protocol"), Interfaces: value("interface"),
			SourceNetwork: value("source_net"), SourcePort: value("source_port"), DestinationNetwork: value("destination_net"), DestinationPort: value("destination_port")}
		for _, flag := range []struct {
			field string
			out   *bool
		}{
			{"enabled", &rule.Enabled}, {"quick", &rule.Quick}, {"log", &rule.Log}, {"interfacenot", &rule.InterfaceNegated},
			{"source_not", &rule.SourceNegated}, {"destination_not", &rule.DestinationNegated},
		} {
			switch value(flag.field) {
			case "0":
			case "1":
				*flag.out = true
			default:
				return nil, false
			}
		}
		if !rule.valid() || sensitive(rule.RuleID, rule.Protocol, rule.Interfaces, rule.SourceNetwork, rule.SourcePort, rule.DestinationNetwork, rule.DestinationPort) {
			return nil, false
		}
		rules = append(rules, rule)
	}
}

func (rule OPNsenseFirewallRule) valid() bool {
	switch rule.Action {
	case "pass", "block", "reject":
	default:
		return false
	}
	switch rule.Direction {
	case "in", "out", "any":
	default:
		return false
	}
	switch rule.Family {
	case "inet", "inet6", "inet46":
	default:
		return false
	}
	if rule.Protocol == "" || rule.SourceNetwork == "" || rule.DestinationNetwork == "" || len(rule.Interfaces) > 512 {
		return false
	}
	if rule.Interfaces != "" {
		for name := range strings.SplitSeq(rule.Interfaces, ",") {
			if !opnsenseDevice.MatchString(name) {
				return false
			}
		}
	}
	for _, field := range []string{rule.Protocol, rule.SourceNetwork, rule.SourcePort, rule.DestinationNetwork, rule.DestinationPort} {
		if !opnsenseRuleOperand.MatchString(field) {
			return false
		}
	}
	return true
}
