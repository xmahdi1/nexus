package inventory

import (
	"strings"
	"testing"
	"time"
)

func TestPFSenseKeaParsesActiveLeases(t *testing.T) {
	now := time.Unix(1780000100, 0)
	v4 := `{"result":0,"arguments":{"leases":[
		{"ip-address":"192.0.2.40","state":0,"cltt":1780000000,"valid-lft":300,"hostname":"fixture-only.example.test"},
		{"ip-address":"192.0.2.41","state":0,"cltt":1780000000,"valid-lft":60}
	]}}`
	leases, ok := pfsenseKeaLeases(v4, true, now)
	if !ok || len(leases) != 1 || leases[0].Address != "192.0.2.40" || leases[0].ExpiresAt.Unix() != 1780000300 {
		t.Fatal("wrong Kea IPv4 observation", leases, ok)
	}
	v6 := `{"result":0,"arguments":{"leases":[{"ip-address":"2001:db8:20::","type":"IA_PD","prefix-len":64,"state":0,"cltt":1780000000,"valid-lft":300}]}}`
	if leases, ok := pfsenseKeaLeases(v6, false, now); !ok || len(leases) != 1 || leases[0].Address != "2001:db8:20::/64" {
		t.Fatal("wrong Kea prefix observation", leases, ok)
	}
	if leases, ok := pfsenseKeaLeases(`{"result":3,"arguments":{"leases":[]}}`, true, now); !ok || len(leases) != 0 {
		t.Fatal("Kea no-lease status should confirm an empty snapshot")
	}
	for _, rejected := range []string{`{"result":1}`, `{"result":0}`, strings.Replace(v6, "2001:db8:20::", "2001:db8:20::1", 1), strings.TrimSuffix(v6, "}")} {
		if _, ok := pfsenseKeaLeases(rejected, false, now); ok {
			t.Fatal("a denied, partial or malformed lease snapshot was accepted")
		}
	}
}

func TestPFSenseReadsTopLevelFilterWithoutPrivateLabels(t *testing.T) {
	raw := "block drop in log inet all label \"Fixture private label\" ridentifier 1000000103 dnqueue 2\n" +
		"anchor \"fixture-anchor/*\" all\n" +
		"anchor all {\n  pass in inet all\n  anchor all {\n    block in all\n  }\n}\n" +
		"pass in quick on ! vtnet0 inet proto tcp from { 192.0.2.0/24 198.51.100.0/24 } to (vtnet0) port = 443 ! received-on vtnet1 flags S/SA keep state\n"
	rules, ok := parsePFSenseFilter(raw)
	if !ok || len(rules) != 2 || rules[0].Details.Tracker != "1000000103" || !rules[0].Details.Log ||
		rules[1].Details.Interfaces != "! vtnet0" || rules[1].Details.DestinationNetwork != "(vtnet0) port = 443" ||
		strings.Contains(documentFacts(rules[0].Details), "Fixture private") {
		t.Fatal("unexpected PF observations", rules, ok)
	}
	if _, ok := parsePFSenseFilter(strings.TrimSuffix(raw, "\n")); ok {
		t.Fatal("accepted a truncated filter snapshot")
	}
	if _, ok := parsePFSenseFilter("anchor all {\n  pass in inet all\n"); ok {
		t.Fatal("accepted a truncated inline anchor")
	}
}

func TestPFSenseReadsGeneratedUnboundAddressRecords(t *testing.T) {
	raw := "local-data: \"Media.Example.Test. A 192.0.2.20\"\n" +
		"local-data: \"media.example.test. A 192.0.2.20\"\n" +
		"local-data: \"media.example.test. AAAA 2001:db8::20\"\n" +
		"local-data: \"localhost. AAAA ::1\"\n"
	records, ok := parsePFSenseUnbound(raw)
	if !ok || len(records) != 3 || records[0].Name != "media.example.test" ||
		documentFacts(records[1].Details) != "AAAA 2001:db8::20" || records[2].Details.Address != "::1" {
		t.Fatal("incorrect generated Unbound records", records, ok)
	}
	for _, invalid := range []string{
		strings.TrimSuffix(raw, "\n"),
		"local-data: \"media.example.test. AAAA 192.0.2.20\"\n",
		"local-data: \"media.example.test. TXT private\"\n",
	} {
		if _, ok := parsePFSenseUnbound(invalid); ok {
			t.Fatal("accepted an invalid generated Unbound snapshot")
		}
	}
}
