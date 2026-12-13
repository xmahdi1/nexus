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

func TestPowerDNSSettingsScopeAndCredentialBinding(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	key := bytes.Repeat([]byte{9}, 32)
	router := NewRouter(database, &config.Config{InventoryEnabled: true, EncryptionKey: key}, nil, nil)
	const path = "/api/servers/dev/inventory/powerdns"
	const piholePath = "/api/servers/dev/inventory/pihole"
	const piholeInput = `{"address":"192.0.2.58","port":443,"tlsName":"pihole.example.test","password":"Disposable application password"}`
	if saved := policyRequest(router, cookie, "PUT", piholePath, piholeInput); saved.Code != 200 {
		t.Fatal("unable to configure the other DNS appliance", saved.Code)
	}
	secret := "DisposablePowerDNSKey"
	input := `{"address":"192.0.2.10","port":443,"tlsName":"powerdns.example.test","password":"` + secret + `","zones":["Example.Test.","child.example.test"]}`
	result := policyRequest(router, cookie, "PUT", path, input)
	var profile inventory.DNSApplianceProfileView
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &profile) != nil || !profile.Configured || len(profile.Zones) != 2 || profile.Zones[0] != "example.test" ||
		result.Header().Get("Cache-Control") != "no-store" || strings.Contains(result.Body.String(), secret) {
		t.Fatal("could not save scoped settings", result.Code)
	}
	var sealed string
	if err := database.Raw("SELECT credential_enc FROM powerdns_inventory_profiles WHERE server_id='dev'").Scan(&sealed).Error; err != nil {
		t.Fatal(err)
	}
	plaintext, err := crypto.DecryptPowerDNSCredential(key, profile.Revision, "dev", sealed)
	defer clear(plaintext)
	if err != nil || string(plaintext) != secret {
		t.Fatal("stored credentials are not decryptable", err)
	}
	if _, err := crypto.DecryptPowerDNSCredential(key, profile.Revision, "prod", sealed); err == nil {
		t.Fatal("credentials were accepted under another gateway")
	}
	for _, check := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", path, "", 200},
		{"PUT", path, strings.Replace(input, "child.example.test", "*.example.test", 1), 400},
		{"PUT", path, strings.Replace(input, "child.example.test", "example.test", 1), 400},
		{"PUT", path, input, 409},
		{"PUT", path, strings.Replace(input, "192.0.2.10", "127.0.0.1", 1), 400},
		{"GET", strings.Replace(path, "/dev/", "/prod/", 1), "", 404},
		{"DELETE", path, `{"revision":"old"}`, 409},
		{"DELETE", path, `{"revision":"` + profile.Revision + `"}`, 200},
	} {
		result := policyRequest(router, cookie, check.method, check.path, check.body)
		if result.Code != check.status || strings.Contains(result.Body.String(), secret) ||
			strings.Contains(result.Body.String(), sealed) {
			t.Fatal("unexpected response or secret disclosure", check.method, result.Code)
		}
	}
	var other inventory.DNSApplianceProfileView
	pihole := policyRequest(router, cookie, "GET", piholePath, "")
	if pihole.Code != 200 || json.Unmarshal(pihole.Body.Bytes(), &other) != nil || !other.Configured {
		t.Fatal("disconnect changed the Pi-hole profile", pihole.Code)
	}
	if err := database.Exec("UPDATE role_grants SET role_id='viewer' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if result := policyRequest(router, cookie, "PUT", path, input); result.Code != 403 {
		t.Fatal("viewer modified appliance settings", result.Code)
	}
}
