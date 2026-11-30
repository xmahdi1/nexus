package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/inventory"
	"gorm.io/gorm"
)

func impactFixtureResource(t *testing.T, database *gorm.DB, n int, server, kind, state string) string {
	t.Helper()
	id := fmt.Sprintf("%064x", n)
	row := inventory.Resource{ID: id, ServerID: server, Kind: kind, NaturalKey: id, DisplayName: fmt.Sprintf("%s-%d", kind, n), Source: "fixture", Fingerprint: "PRIVATE-FINGERPRINT", DataState: state, LastVerifiedAt: time.Now()}
	if err := database.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	return id
}

func impactFixtureLink(t *testing.T, database *gorm.DB, n int, server, from, to, kind, source, state string) {
	t.Helper()
	row := inventory.Relationship{ID: fmt.Sprintf("%064x", n), ServerID: server, SourceID: from, TargetID: to, Kind: kind, Source: source, LastRunID: "impact-run", DataState: state, LastVerifiedAt: time.Now()}
	if err := database.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
}

func TestImpactScopesEndpointsAndFiltersBeforePagination(t *testing.T) {
	database, disabled, cookie, actor := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	volume := impactFixtureResource(t, database, 1, "dev", "docker_volume", "fresh")
	host := impactFixtureResource(t, database, 2, "dev", "host", "fresh")
	consumer := impactFixtureResource(t, database, 3, "dev", "container", "fresh")
	other := impactFixtureResource(t, database, 4, "dev", "container", "fresh")
	hidden := impactFixtureResource(t, database, 5, "prod", "container", "fresh")
	retired := impactFixtureResource(t, database, 6, "dev", "container", "retired")
	now := time.Now().UTC()
	if err := database.Create(&inventory.ResourceLabel{ResourceID: hidden, Label: "HIDDEN-ALIAS", Revision: 1, UpdatedBy: actor, UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&inventory.ResourceLabel{ResourceID: retired, Label: "RETIRED-ALIAS", Revision: 1, UpdatedBy: actor, UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&inventory.ResourceLabel{ResourceID: consumer, Label: "Database consumer", Revision: 1, UpdatedBy: actor, UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	impactFixtureLink(t, database, 1, "dev", hidden, volume, "mounts_volume", "docker", "fresh")
	impactFixtureLink(t, database, 2, "dev", host, volume, "has_docker_volume", "docker-volume", "fresh")
	impactFixtureLink(t, database, 3, "dev", consumer, volume, "manual-dependency", "manual", "fresh")
	impactFixtureLink(t, database, 4, "dev", retired, volume, "mounts_volume", "docker", "fresh")
	impactFixtureLink(t, database, 9, "dev", consumer, volume, "mounts_volume", "docker", "fresh")
	impactFixtureLink(t, database, 10, "dev", other, volume, "mounts_volume", "docker", "fresh")
	path := "/api/servers/dev/inventory/resources/" + volume + "/impact"
	if r := policyRequest(disabled, cookie, "GET", path, ""); r.Code != 404 {
		t.Fatal("feature disabled", r.Code)
	}
	read := func(query string) inventory.ImpactPage {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path+query, "")
		var page inventory.ImpactPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(r.Code, r.Body)
		}
		for _, secret := range []string{"HIDDEN-ALIAS", "RETIRED-ALIAS", "PRIVATE-FINGERPRINT", "prod"} {
			if strings.Contains(r.Body.String(), secret) {
				t.Fatal("scope leak", secret, r.Body)
			}
		}
		return page
	}
	page := read("?limit=1")
	if !page.Supported || len(page.Items) != 1 || page.Items[0].Dependent.ID != consumer || page.Next != fmt.Sprintf("%064x", 9) || page.Items[0].Dependent.Annotations.Label != "Database consumer" {
		t.Fatal("filtered after limit or reversed direction", page)
	}
	for _, warning := range []string{"collection_missing", "source_unavailable", "unclassified_relationships", "retired_relationships", "more_relationships", "provenance_unavailable"} {
		if !slices.Contains(page.Warnings, warning) {
			t.Fatal("gap hidden", warning, page.Warnings)
		}
	}
	page = read("?limit=1&after=" + page.Next)
	if len(page.Items) != 1 || page.Items[0].Dependent.ID != other || page.Next != "" {
		t.Fatal("unstable cursor", page)
	}
	if err := database.Delete(&inventory.Relationship{}, "id=?", fmt.Sprintf("%064x", 3)).Error; err != nil {
		t.Fatal(err)
	}
	if slices.Contains(read("?limit=1").Warnings, "unclassified_relationships") {
		t.Fatal("foreign endpoint influenced warning flags")
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=no", "?after=bad"} {
		if r := policyRequest(router, cookie, "GET", path+query, ""); r.Code != 400 {
			t.Fatal(query, r.Code)
		}
	}
	for _, suffix := range []string{strings.Replace(path, "/dev/", "/prod/", 1), strings.Replace(path, volume, fmt.Sprintf("%064x", 9999), 1)} {
		if r := policyRequest(router, cookie, "GET", suffix, ""); r.Code != 404 {
			t.Fatal("resource oracle", r.Code)
		}
	}
	if err := database.Exec("UPDATE role_grants SET scope_id='prod' WHERE principal_id=?", actor).Error; err != nil {
		t.Fatal(err)
	}
	if r := policyRequest(router, cookie, "GET", path, ""); r.Code != 404 {
		t.Fatal("revoked scope", r.Code)
	}
}

func TestImpactSeparatesFreshnessCoverageAndProvenance(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	volume := impactFixtureResource(t, database, 1, "dev", "docker_volume", "fresh")
	consumer := impactFixtureResource(t, database, 2, "dev", "container", "fresh")
	impactFixtureLink(t, database, 1, "dev", consumer, volume, "mounts_volume", "docker", "fresh")
	now := time.Now().UTC()
	if err := database.Create(&inventory.Run{ID: "impact-run", ServerID: "dev", ActorID: "PRIVATE-ACTOR", Warning: "PRIVATE-WARNING", Status: "succeeded", StartedAt: now, FinishedAt: &now}).Error; err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"docker", "docker-volume"} {
		if err := database.Create(&inventory.SourceResult{RunID: "impact-run", ServerID: "dev", Source: source, Status: "ok", CollectedAt: now}).Error; err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/servers/dev/inventory/resources/" + volume + "/impact"
	read := func() inventory.ImpactPage {
		t.Helper()
		r := policyRequest(router, cookie, "GET", path, "")
		var p inventory.ImpactPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &p) != nil || strings.Contains(r.Body.String(), "PRIVATE-") {
			t.Fatal(r.Code, r.Body)
		}
		return p
	}
	page := read()
	if len(page.Warnings) != 0 || len(page.Items) != 1 || page.Items[0].Basis != "reference" || page.Items[0].Relationship.Evidence.Confidence != "observed" {
		t.Fatal(page)
	}
	if err := database.Model(&inventory.Relationship{}).Where("server_id='dev'").Update("last_verified_at", now.Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Model(&inventory.Resource{}).Where("id=?", consumer).Update("last_verified_at", now.Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Model(&inventory.SourceResult{}).Where("source='docker'").Updates(map[string]any{"status": "failed", "collected_at": now.Add(-time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	page = read()
	for _, warning := range []string{"relationship_stale", "dependent_stale", "source_stale", "source_unavailable", "provenance_unavailable"} {
		if !slices.Contains(page.Warnings, warning) {
			t.Fatal(warning, page.Warnings)
		}
	}
	if page.Items[0].Relationship.Evidence.Confidence != "unknown" || page.Items[0].Relationship.DataState != "stale" {
		t.Fatal(page.Items)
	}
	if err := database.Model(&inventory.Resource{}).Where("id=?", volume).Update("data_state", "retired").Error; err != nil {
		t.Fatal(err)
	}
	page = read()
	if len(page.Items) != 0 || page.Resource.Annotations != nil || !slices.Contains(page.Warnings, "resource_retired") {
		t.Fatal("retired resource shown as current", page)
	}
}

func TestImpactDoesNotTreatGroupingCandidatesOrInventedEdgesAsDependencies(t *testing.T) {
	database, _, cookie, _ := rbacFixture(t, "viewer", "server", "dev")
	router := NewRouter(database, &config.Config{InventoryEnabled: true}, nil, nil)
	project := impactFixtureResource(t, database, 1, "dev", "compose_project", "fresh")
	consumer := impactFixtureResource(t, database, 2, "dev", "container", "fresh")
	impactFixtureLink(t, database, 1, "dev", consumer, project, "belongs_to_project", "docker", "fresh")
	path := "/api/servers/dev/inventory/resources/" + project + "/impact"
	r := policyRequest(router, cookie, "GET", path, "")
	var page inventory.ImpactPage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || page.Supported || len(page.Items) != 0 || !slices.Contains(page.Warnings, "kind_unsupported") || !slices.Contains(page.Warnings, "unclassified_relationships") {
		t.Fatal(r.Code, r.Body)
	}
	if r := policyRequest(router, cookie, "POST", path, `{}`); r.Code != 403 {
		t.Fatal("impact mutation endpoint exists", r.Code)
	}
}
