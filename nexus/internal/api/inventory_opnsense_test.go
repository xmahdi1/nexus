package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/inventory"
)

func TestOPNsenseSettingsScopeAndCredentialBinding(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	key := bytes.Repeat([]byte{9}, 32)
	router := NewRouter(database, &config.Config{InventoryEnabled: true, EncryptionKey: key}, nil, nil)
	const path = "/api/servers/dev/inventory/opnsense"
	apiKey, secret := strings.Repeat("J", 32), strings.Repeat("V", 32)
	input := `{"address":"192.0.2.10","port":443,"tlsName":"firewall.example.test","apiKey":"` + apiKey + `","apiSecret":"` + secret + `","unboundDns":true,"keaIpv4":true,"keaIpv6":false,"firewallRules":true,"dnsmasqDhcp":true}`
	result := policyRequest(router, cookie, "PUT", path, input)
	var profile inventory.OPNsenseProfileView
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &profile) != nil || !profile.Configured || !profile.UnboundDNS || !profile.KeaIPv4 || profile.KeaIPv6 || !profile.FirewallRules ||
		!profile.DnsmasqDHCP || result.Header().Get("Cache-Control") != "no-store" || strings.Contains(result.Body.String(), secret) {
		t.Fatal("could not save scoped settings", result.Code)
	}
	var sealed string
	if err := database.Raw("SELECT credential_enc FROM opnsense_inventory_profiles WHERE server_id='dev'").Scan(&sealed).Error; err != nil {
		t.Fatal(err)
	}
	plaintext, err := crypto.DecryptOPNsenseCredential(key, profile.Revision, "dev", sealed)
	defer clear(plaintext)
	if err != nil || string(plaintext) != apiKey+":"+secret {
		t.Fatal("stored credentials are not decryptable", err)
	}
	if _, err := crypto.DecryptOPNsenseCredential(key, profile.Revision, "prod", sealed); err == nil {
		t.Fatal("credentials were accepted under another gateway")
	}
	legacyInput := strings.Replace(input, `,"keaIpv4":true,"keaIpv6":false,"firewallRules":true,"dnsmasqDhcp":true`, `,"revision":"`+profile.Revision+`"`, 1)
	result = policyRequest(router, cookie, "PUT", path, legacyInput)
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &profile) != nil || !profile.KeaIPv4 || profile.KeaIPv6 || !profile.FirewallRules || !profile.DnsmasqDHCP {
		t.Fatal("updating with an earlier payload changed source settings", result.Code)
	}
	for _, check := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", path, "", 200},
		{"PUT", path, input, 409},
		{"PUT", path, strings.Replace(input, "192.0.2.10", "127.0.0.1", 1), 400},
		{"GET", strings.Replace(path, "/dev/", "/prod/", 1), "", 404},
		{"DELETE", path, `{"revision":"old"}`, 409},
		{"DELETE", path, `{"revision":"` + profile.Revision + `"}`, 200},
	} {
		result := policyRequest(router, cookie, check.method, check.path, check.body)
		if result.Code != check.status || strings.Contains(result.Body.String(), secret) ||
			strings.Contains(result.Body.String(), apiKey) || strings.Contains(result.Body.String(), sealed) {
			t.Fatal("unexpected response or secret disclosure", check.method, result.Code)
		}
	}
	if err := database.Exec("UPDATE role_grants SET role_id='viewer' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if result := policyRequest(router, cookie, "PUT", path, input); result.Code != 403 {
		t.Fatal("viewer modified appliance settings", result.Code)
	}
}
