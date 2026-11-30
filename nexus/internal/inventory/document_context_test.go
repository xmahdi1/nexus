package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestNetworkAndApplicationReportsUseRecordedContextWithoutCrossingSharedResources(t *testing.T) {
	s := fixture(t)
	obs := observation()
	imageID := "sha256:" + strings.Repeat("d", 64)
	networkID := strings.Repeat("c", 64)
	obs.Containers = []Container{
		{ID: strings.Repeat("a", 64), Name: "calendar-web", Image: "calendar:1", ImageID: imageID, State: "running", ComposeProject: "calendar", networkIDs: []string{networkID}, volumeNames: []string{"shared-data"}},
		{ID: strings.Repeat("b", 64), Name: "other-project-worker", Image: "calendar:1", ImageID: imageID, State: "running", ComposeProject: "other-project", networkIDs: []string{networkID}, volumeNames: []string{"shared-data"}},
	}
	obs.DockerNetworks = []DockerNetwork{{ID: networkID, Name: "shared-network", Driver: "bridge", Scope: "local"}}
	obs.DockerVolumes = []DockerVolume{{Name: "shared-data", Driver: "local", Scope: "local"}}
	obs.DockerImages = []DockerImage{{ID: imageID, References: []string{"calendar:1"}}}
	obs.Ports = []Port{{ContainerID: obs.Containers[0].ID, Protocol: "tcp", Address: "127.0.0.1", Port: 8080, TargetPort: 80, Exposure: "published"}}
	obs.Interfaces = []NetworkInterface{{Name: "eth0", MTU: 1500, State: "UP"}}
	obs.Addresses = []NetworkAddress{{InterfaceName: "eth0", Address: "192.0.2.10", PrefixLength: 24, Scope: "global"}}
	var err error
	obs.Routes, err = parseRoutes(`[{"dst":"default","dev":"eth0","gateway":"192.0.2.1"}]`, 4)
	if err != nil {
		t.Fatal(err)
	}
	obs.ProxyRoutes = []ProxyRoute{{Engine: "nginx", Host: "calendar.example.test", Path: "/", MatchKind: "prefix", Port: 443, TLS: true, Upstreams: []string{"http://127.0.0.1:8080"}}}
	obs.ProxyCertificates = []ProxyCertificate{{Engine: "nginx", Host: "calendar.example.test", Port: 443, Slot: hash("certificate-slot"), FingerprintSHA256: hash("certificate"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}}
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return obs, nil })
	actor := authorization.LegacyPrincipal
	scan := func() {
		t.Helper()
		if _, err := s.Discover(context.Background(), actor, "dev"); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	root := resourceID("dev", "compose_project", "calendar")
	other := resourceID("dev", "container", obs.Containers[0].ID)
	for id, note := range map[string]string{root: "Runbook: verify the calendar backup before maintenance.", other: "NEIGHBOR-PRIVATE-RUNBOOK"} {
		if err := s.DB.Exec("INSERT INTO inventory_asset_documents(resource_id,revision,notes,updated_at)VALUES(?,1,?,CURRENT_TIMESTAMP)", id, note).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(id string) AssetDocument {
		t.Helper()
		report, err := s.AssetDocument(context.Background(), actor, "dev", id)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	app := read(root)
	if app.Context == nil || len(app.Context.Resources) != 5 || len(app.Context.Relationships) != 5 {
		t.Fatal("missing application runtime context", app.Context)
	}
	encoded, _ := json.Marshal(app)
	for _, forbidden := range []string{"other-project-worker", "NEIGHBOR-PRIVATE-RUNBOOK"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatal("shared resource expanded into another app or its notes", forbidden)
		}
	}
	for _, name := range []string{"calendar-web", "shared-network", "shared-data", "calendar:1"} {
		if !strings.Contains(app.Markdown, name) {
			t.Fatal("related facts absent", name)
		}
	}
	if !strings.Contains(app.Markdown, "## Related inventory") || !strings.Contains(app.Markdown, "Runbook: verify") {
		t.Fatal(app.Markdown)
	}
	if next := read(root); next.Markdown != app.Markdown {
		t.Fatal("unchanged report regenerated differently")
	}
	scan()
	if next := read(root); next.Notes != app.Notes || len(next.Context.Resources) != 5 {
		t.Fatal("rediscovery lost notes or context", next)
	}
	network := read(resourceID("dev", "docker_network", networkID))
	if network.Context == nil || !strings.Contains(network.Markdown, "other-project-worker") {
		t.Fatal("network omitted its other recorded member", network)
	}
	proxy := read(resourceID("dev", "proxy_route", obs.ProxyRoutes[0].key()))
	if proxy.Context == nil || len(proxy.Context.Resources) != 2 || len(proxy.Context.Relationships) != 2 || strings.Contains(proxy.Markdown, "calendar-web") || !strings.Contains(proxy.Context.Scope, "unverified") {
		t.Fatal("proxy context guessed a backend or omitted certificate", proxy.Context)
	}
	iface := read(resourceID("dev", "interface", "eth0"))
	if iface.Context == nil || len(iface.Context.Resources) != 3 || !strings.Contains(iface.Markdown, "192.0.2.1") {
		t.Fatal("interface context lost routes or next hop", iface.Context)
	}
	gw, _ := configuredGateway(obs.Routes[0])
	gateway := read(resourceID("dev", "gateway_address", gw.key()))
	if gateway.Context == nil || len(gateway.Context.Resources) != 2 {
		t.Fatal("gateway expanded beyond recorded routes/interfaces", gateway.Context)
	}
	// Stale observations stay visible with their own freshness and provenance.
	volume := resourceID("dev", "docker_volume", "shared-data")
	old := time.Now().Add(-time.Hour)
	if err := s.DB.Model(&Resource{}).Where("id=?", volume).Update("last_verified_at", old).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Model(&Relationship{}).Where("target_id=?", volume).Updates(map[string]any{"last_verified_at": old, "last_run_id": "missing-run"}).Error; err != nil {
		t.Fatal(err)
	}
	stale := read(root)
	for _, item := range stale.Context.Resources {
		if item.ID == volume && item.DataState != "stale" {
			t.Fatal("stale member shown as fresh")
		}
	}
	for _, link := range stale.Context.Relationships {
		if link.TargetID == volume && (link.DataState != "stale" || link.Evidence.Confidence != "unknown" || link.LastRunID != "") {
			t.Fatal("stale/unknown relation overstated", link)
		}
	}
	if err := s.DB.Model(&Resource{}).Where("id=?", volume).Update("data_state", "retired").Error; err != nil {
		t.Fatal(err)
	}
	retired := read(root)
	for _, item := range retired.Context.Resources {
		if item.ID == volume {
			t.Fatal("retired neighbor included as current context")
		}
	}
	if err := s.DB.Model(&Resource{}).Where("id=?", root).Update("data_state", "retired").Error; err != nil {
		t.Fatal(err)
	}
	retired = read(root)
	if len(retired.Context.Resources) != 0 || len(retired.Context.Relationships) != 0 || retired.Notes != app.Notes {
		t.Fatal("retired root showed current context or lost manual notes", retired)
	}
}

func TestReportContextHasBoundedDeterministicMembers(t *testing.T) {
	s := fixture(t)
	obs := observation()
	obs.Containers = nil
	obs.Ports = nil
	for i := 1; i <= 150; i++ {
		obs.Containers = append(obs.Containers, Container{ID: fmt.Sprintf("%064x", i), Name: fmt.Sprintf("member-%03d", i), Image: "fixture:1", State: "running", ComposeProject: "fleet"})
	}
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return obs, nil })
	actor := authorization.LegacyPrincipal
	if _, err := s.Discover(context.Background(), actor, "dev"); err != nil {
		t.Fatal(err)
	}
	id := resourceID("dev", "compose_project", "fleet")
	report, err := s.AssetDocument(context.Background(), actor, "dev", id)
	if err != nil || report.Context == nil || !report.Context.Limited || len(report.Context.Relationships) != 100 || len(report.Context.Resources) != 100 || !strings.Contains(report.Markdown, "Context is incomplete") {
		t.Fatal(report.Context, err)
	}
	again, err := s.AssetDocument(context.Background(), actor, "dev", id)
	if err != nil || again.Markdown != report.Markdown {
		t.Fatal("bounded report changed order", err)
	}
}
