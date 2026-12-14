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

func TestTailnetSettingsScopeAndCredentialBinding(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	key := bytes.Repeat([]byte{9}, 32)
	router := NewRouter(database, &config.Config{InventoryEnabled: true, EncryptionKey: key}, nil, nil)
	const base = "/api/servers/dev/inventory/"
	const secret = "DisposableTailnetFixtureSecret"
	const cloud = `{"tailnet":"lab.example.test","clientId":"fixture-client","credential":"` + secret + `"}`
	const selfHosted = `{"address":"192.0.2.5","port":443,"tlsName":"headscale.example.test","credential":"` + secret + `"}`
	for _, check := range []struct{ provider, input string }{{"tailscale", cloud}, {"headscale", selfHosted}} {
		path := base + check.provider
		put := policyRequest(router, cookie, "PUT", path, check.input)
		var profile inventory.TailnetProfileView
		if put.Code != 200 || json.Unmarshal(put.Body.Bytes(), &profile) != nil || !profile.Configured ||
			strings.Contains(put.Body.String(), secret) || put.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unable to save scoped, redacted profile", put.Code)
		}
		var sealed string
		if err := database.Raw("SELECT credential_enc FROM tailnet_inventory_profiles WHERE id=? AND provider=?", profile.Revision, check.provider).Scan(&sealed).Error; err != nil {
			t.Fatal(err)
		}
		credential, err := crypto.DecryptTailnetCredential(key, profile.Revision, "dev:"+check.provider, sealed)
		defer clear(credential)
		if err != nil || string(credential) != secret {
			t.Fatal("encrypted credential was not bound to the profile", err)
		}
		if _, err := crypto.DecryptTailnetCredential(key, profile.Revision, "foreign:"+check.provider, sealed); err == nil {
			t.Fatal("credential accepted in a different host scope")
		}
		if _, err := crypto.DecryptTailnetCredential(key, profile.Revision, "dev", sealed); err == nil {
			t.Fatal("credential accepted without its provider binding")
		}
		for _, attempt := range []struct {
			method, path, body string
			status             int
		}{
			{"GET", path, "", 200},
			{"PUT", path, check.input, 409},
			{"GET", strings.Replace(path, "/dev/", "/prod/", 1), "", 404},
			{"DELETE", path, `{"revision":"old"}`, 409},
			{"DELETE", path, `{"revision":"` + profile.Revision + `"}`, 200},
		} {
			response := policyRequest(router, cookie, attempt.method, attempt.path, attempt.body)
			if response.Code != attempt.status || strings.Contains(response.Body.String(), secret) || strings.Contains(response.Body.String(), sealed) {
				t.Fatal("unexpected response or secret disclosure", attempt.method, response.Code)
			}
		}
	}
	for provider, input := range map[string]string{
		"tailscale": strings.Replace(cloud, "lab.example.test", "../../other", 1),
		"headscale": strings.Replace(selfHosted, "192.0.2.5", "169.254.169.254", 1),
	} {
		if result := policyRequest(router, cookie, "PUT", base+provider, input); result.Code != 400 {
			t.Fatal("unsafe endpoint or tailnet accepted", provider, result.Code)
		}
	}
	if err := database.Exec("UPDATE role_grants SET role_id='viewer' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if result := policyRequest(router, cookie, "PUT", base+"tailscale", cloud); result.Code != 403 {
		t.Fatal("viewer modified settings", result.Code)
	}
}
