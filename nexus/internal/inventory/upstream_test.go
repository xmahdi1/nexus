package inventory

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestConfiguredUpstreamIdentityLifecycleAndProjections(t *testing.T) {
	s := fixture(t)
	obs := observation()
	// Use the collector parser, including its credential and address allowlist.
	parsed := parseProxyScan(`{"routes":[
 {"host":"app.example.test","path":"/","match":"prefix","port":443,"tls":true,"upstreams":["http://backend:8080","http://127.0.0.1:9000"]},
 {"host":"app.example.test","path":"/api","match":"prefix","port":443,"tls":true,"upstreams":["http://backend:8080"]}
 ],"certificates":[],"complete":true,"tlsComplete":true}`, "nginx")
	if !parsed.routesComplete || len(parsed.routes) != 2 {
		t.Fatal("fixture configuration rejected", parsed)
	}
	nginx := parsed.routes
	caddy := ProxyRoute{Engine: "caddy", Host: "other.example.test", Path: "/", MatchKind: "caddy", Port: 80, Upstreams: []string{"http://backend:8080"}}
	obs.ProxyRoutes = append(append([]ProxyRoute{}, nginx...), caddy)
	obs.Containers[0].Name = "backend"
	obs.Ports = append(obs.Ports, Port{Protocol: "tcp", Address: "127.0.0.1", Port: 9000, Exposure: "listener"})
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return obs, nil })
	actor := authorization.LegacyPrincipal
	scan := func() {
		t.Helper()
		if _, err := s.Discover(context.Background(), actor, "dev"); err != nil {
			t.Fatal(err)
		}
	}
	upstreams := func() map[string]Item {
		t.Helper()
		page, err := s.Read(actor, "dev")
		if err != nil {
			t.Fatal(err)
		}
		items := map[string]Item{}
		for _, item := range page.Items {
			if item.Kind == "proxy_upstream" {
				items[item.ID] = item
			}
		}
		return items
	}
	scan()
	items := upstreams()
	if len(items) != 3 {
		t.Fatal("conflated engine identities or duplicated shared destinations", items)
	}
	primary, _ := configuredUpstream("nginx", "http://backend:8080")
	id := resourceID("dev", "proxy_upstream", primary.key())
	firstSeen := items[id].FirstSeenAt
	if err := s.DB.Create(&ResourceLabel{ResourceID: id, Label: "Configured app destination", Revision: 1, UpdatedBy: actor, UpdatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&ExplorerPin{ActorID: actor, ResourceID: id, CreatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	scan()
	if got := upstreams()[id]; !got.FirstSeenAt.Equal(firstSeen) || got.Details.(ProxyUpstream) != primary {
		t.Fatal("rediscovery changed identity", got)
	}
	links, err := s.Relationships(actor, "dev", "", 200)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, link := range links.Items {
		if link.Kind == "uses_configured_upstream" {
			count++
			if _, ok := items[link.TargetID]; !ok {
				t.Fatal("configuration linked to a guessed backend", link)
			}
		}
		if _, ok := items[link.SourceID]; ok {
			t.Fatal("invented backend identity from a name or listener", link)
		}
	}
	if count != 4 {
		t.Fatal("missing direct configuration references", count)
	}
	impact, err := s.Impact(context.Background(), actor, "dev", id, "", 100)
	if err != nil || !impact.Supported || len(impact.Items) != 2 {
		t.Fatal(impact, err)
	}
	for _, item := range impact.Items {
		if item.Dependent.Kind != "proxy_route" || item.Basis != "reference" || item.Relationship.Evidence.Confidence != "observed" || !strings.Contains(item.Relationship.Evidence.Description, "reachability are unverified") {
			t.Fatal(item)
		}
	}
	for _, query := range []string{"backend", "127.0.0.0/8", "9000"} {
		page, err := s.Search(context.Background(), actor, SearchOptions{Query: query, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range page.Items {
			if item.Kind == "proxy_upstream" && slices.ContainsFunc(item.MatchedFields, func(field string) bool { return strings.HasPrefix(field, "upstream") }) {
				found = true
			}
		}
		if !found {
			t.Fatal("configured destination missing from search", query, page)
		}
	}
	report, err := s.AssetDocument(context.Background(), actor, "dev", id)
	if err != nil || !strings.Contains(report.Markdown, "backend identity and reachability unverified") || len(report.Relationships) != 2 {
		t.Fatal(report, err)
	}
	host, err := s.Document(context.Background(), actor, "dev")
	if err != nil || !strings.Contains(host.Markdown, "### Configured proxy upstreams") {
		t.Fatal(host, err)
	}
	obs.ProxyRoutes, obs.NginxOK = []ProxyRoute{caddy}, false
	scan()
	for _, item := range upstreams() {
		want := "fresh"
		if item.Details.(ProxyUpstream).Engine == "nginx" {
			want = "stale"
		}
		if item.DataState != want {
			t.Fatal("collector lifecycle crossed engines", item)
		}
	}
	obs.NginxOK = true
	scan()
	scan()
	if upstreams()[id].DataState != "retired" {
		t.Fatal("confirmed absence did not retire upstream")
	}
	history, err := s.History(actor, "dev", id, "", 20)
	if err != nil || len(history.Items) != 2 || history.Items[0].Kind != "retired" {
		t.Fatal("repeated absence changed history", history, err)
	}
	obs.ProxyRoutes = append(append([]ProxyRoute{}, nginx...), caddy)
	scan()
	page, err := s.Explorer(context.Background(), actor, ExplorerOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range page.Items {
		if item.ID == id {
			found = item.Annotations != nil && item.Annotations.Label == "Configured app destination" && item.Annotations.Pinned && item.FirstSeenAt.Equal(firstSeen)
		}
	}
	if !found {
		t.Fatal("reappearance lost stable history or manual overlay")
	}
	// A new configured address replaces upstream references without renaming routes.
	routeID := resourceID("dev", "proxy_route", nginx[0].key())
	for i := range obs.ProxyRoutes {
		if obs.ProxyRoutes[i].Engine == "nginx" {
			obs.ProxyRoutes[i].Upstreams = []string{"https://replacement.example.test:8443"}
		}
	}
	scan()
	if upstreams()[id].DataState != "retired" {
		t.Fatal("old destination remained current")
	}
	var route Resource
	if err := s.DB.Take(&route, "id=?", routeID).Error; err != nil || route.DataState != "fresh" {
		t.Fatal("configuration edit changed route identity", route, err)
	}
}

func TestConfiguredUpstreamRejectsUnsafeAndUnresolvedMetadata(t *testing.T) {
	for _, address := range []string{"http://user:credential@backend:80", "http://backend:80/path", "http://backend:80?token=secret", "http://backend:80#fragment", "http://backend", "http://backend:0", "http://backend:65536", "unix:/run/service.sock", "http://$backend:80", "http://[fe80::1%eth0]:80", "http://backend:80\n"} {
		if _, ok := configuredUpstream("nginx", address); ok {
			t.Fatal("unsafe upstream admitted", address)
		}
		raw, _ := json.Marshal(map[string]any{"routes": []ProxyRoute{{Host: "app.example.test", Path: "/", MatchKind: "prefix", Port: 80, Upstreams: []string{address}}}, "certificates": []publicCertificate{}, "complete": true, "tlsComplete": true})
		if got := parseProxyScan(string(raw), "nginx"); got.routesComplete || len(got.routes) != 0 {
			t.Fatal("unsafe collector route admitted", got)
		}
	}
	if _, ok := configuredUpstream("unknown", "http://backend:80"); ok {
		t.Fatal("invented collector authority")
	}
}
