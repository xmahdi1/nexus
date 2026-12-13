package api

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/inventory"
)

func TestInfrastructureMapScopeAndExport(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	root := impactFixtureResource(t, database, 1, "dev", "host", "fresh")
	child := impactFixtureResource(t, database, 2, "dev", "host", "fresh")
	hidden := impactFixtureResource(t, database, 3, "prod", "host", "fresh")
	for _, id := range []string{root, child, hidden} {
		if err := database.Exec("INSERT INTO inventory_hosts(resource_id,hostname,os,kernel)VALUES(?,?,?,?)", id, "fixture", "Linux", "fixture").Error; err != nil {
			t.Fatal(err)
		}
	}
	impactFixtureLink(t, database, 1, "dev", root, child, "fixture-local", "ssh", "fresh")
	impactFixtureLink(t, database, 2, "dev", child, hidden, "fixture-foreign", "ssh", "fresh")
	path := "/api/servers/dev/inventory/resources/" + root + "/map"
	result := policyRequest(router, cookie, "GET", path+"?depth=5&addresses=true", "")
	var page inventory.InfrastructureMap
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &page) != nil ||
		len(page.Resources) != 2 || len(page.Links) != 1 || strings.Contains(result.Body.String(), "prod") {
		t.Fatal(result.Code, result.Body.String())
	}
	if result := policyRequest(router, cookie, "GET", path+"?depth=5&format=markdown", ""); result.Code != 403 {
		t.Fatal("viewer exported a map", result.Code)
	}
	if err := database.Exec("UPDATE role_grants SET role_id='admin' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	result = policyRequest(router, cookie, "GET", path+"?depth=5&format=markdown", "")
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &page) != nil ||
		!strings.Contains(page.Markdown, "host-2") || strings.Contains(result.Body.String(), "prod") {
		t.Fatal("export scope", result.Code, result.Body.String())
	}
}

func TestInfrastructureMapProxmoxMatchesRespectReadAndExportScopes(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	root := impactFixtureResource(t, database, 1, "dev", "proxmox_qemu", "fresh")
	peer := impactFixtureResource(t, database, 2, "prod", "proxmox_qemu", "fresh")
	for server, id := range map[string]string{"dev": root, "prod": peer} {
		if err := database.Exec(`INSERT INTO proxmox_inventory_profiles(id,server_id,node,cluster_scope,tls_name,ca_pem,token_enc,created_at)
			VALUES(?,?, 'pve-one',0,'pve.example.test','','',CURRENT_TIMESTAMP)`, "profile-"+server, server).Error; err != nil {
			t.Fatal(err)
		}
		row := struct {
			ResourceID string
			inventory.ProxmoxResource
		}{ResourceID: id, ProxmoxResource: inventory.ProxmoxResource{
			Node: "pve-one", ObjectType: "qemu", Name: "fixture", GuestID: 200, State: "running",
			GuestUID: "abcdefghijklmnopqrst", GuestRegistrationMS: 1760000000123,
		}}
		if err := database.Table("inventory_proxmox_resources").Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/servers/dev/inventory/resources/" + root + "/map?depth=3"
	readMap := func(query string, matches bool) {
		t.Helper()
		result := policyRequest(router, cookie, "GET", path+query, "")
		want := 1
		if matches {
			want = 2
		}
		var page inventory.InfrastructureMap
		if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &page) != nil ||
			len(page.Resources) != want || strings.Contains(result.Body.String(), "name-prod") != matches ||
			(matches && (len(page.Links) != 1 || !page.Links[0].ProxmoxMatch)) {
			t.Fatal(result.Code, result.Body.String())
		}
	}
	readMap("&proxmox=true", false)
	if err := database.Create(&authorization.Grant{
		ID: "peer-read", PrincipalID: actor, PrincipalKind: "user", RoleID: "viewer",
		ScopeType: "server", ScopeID: "prod", CreatedBy: "fixture", CreatedAt: time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	readMap("", false)
	readMap("&proxmox=true", true)
	readMap("&proxmox=true&format=markdown", false)
}

func TestProxmoxProfileScopeEncryptionAndRevision(t *testing.T) {
	database, _, cookie, actor := rbacFixture(t, "admin", "server", "dev")
	key := bytes.Repeat([]byte{9}, 32)
	router := NewRouter(database, &config.Config{InventoryEnabled: true, EncryptionKey: key}, nil, nil)
	const path = "/api/servers/dev/inventory/proxmox"
	const tokenID = "nexus@pve!fixture"
	raw := make([]byte, 16)
	rand.Read(raw)
	token := fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
	input := `{"tlsName":"pve.example.test","cluster":true,"guestTopology":true,"guestSnapshots":true,"tokenId":"` + tokenID + `","secret":"` + token + `"}`
	response := policyRequest(router, cookie, "PUT", path, input)
	var profile inventory.ProxmoxProfileView
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &profile) != nil || !profile.Configured ||
		!profile.Cluster || !profile.GuestTopology || !profile.GuestSnapshots || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(response.Code, response.Body.String())
	}
	var sealed string
	if err := database.Raw("SELECT token_enc FROM proxmox_inventory_profiles WHERE server_id='dev'").Scan(&sealed).Error; err != nil || sealed == "" ||
		strings.Contains(sealed, token) {
		t.Fatal("stored credential was not sealed", err)
	}
	if plaintext, err := crypto.DecryptProxmoxToken(key, profile.Revision, "dev", sealed); err != nil || string(plaintext) != "PVEAPIToken="+tokenID+"="+token {
		t.Fatal("credential was not bound to its profile", err)
	}
	if _, err := crypto.DecryptProxmoxToken(key, profile.Revision, "prod", sealed); err == nil {
		t.Fatal("same credential was accepted under a different host")
	}
	for _, request := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", path, "", 200},
		{"PUT", path, input, 409},
		{"GET", strings.Replace(path, "/dev/", "/prod/", 1), "", 404},
		{"DELETE", path, `{"revision":"old"}`, 409},
		{"DELETE", path, `{"revision":"` + profile.Revision + `"}`, 200},
	} {
		r := policyRequest(router, cookie, request.method, request.path, request.body)
		if r.Code != request.status || strings.Contains(r.Body.String(), token) || strings.Contains(r.Body.String(), tokenID) ||
			strings.Contains(r.Body.String(), sealed) {
			t.Fatal("credential disclosure or unexpected response", request.method, r.Code)
		}
	}
	if err := database.Exec("UPDATE role_grants SET role_id='viewer' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 403 {
		t.Fatal("viewer managed a profile", r.Code)
	}
}
