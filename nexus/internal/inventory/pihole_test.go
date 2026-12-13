package inventory

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestPiHoleInventoryReadsScopedRecordsAndClosesSession(t *testing.T) {
	ctx := context.Background()
	const actor = authorization.LegacyPrincipal
	const password = "Disposable Pi-hole application password"
	sid := strings.Repeat("I", 32)
	var logins, signouts, reads atomic.Int32
	var partial atomic.Bool
	var cancelOnRead atomic.Pointer[context.CancelFunc]
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" {
			t.Error("session must travel in the request header")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/auth":
			logins.Add(1)
			var input struct{ Password string }
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Password != password || r.Header.Get("X-FTL-SID") != "" {
				t.Error("invalid login request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"session":{"valid":true,"validity":300,"sid":%q,"csrf":"disposable-csrf"}}`, sid)
		case "DELETE /api/auth":
			signouts.Add(1)
			if r.Header.Get("X-FTL-SID") != sid {
				t.Error("invalid session cleanup")
			}
			w.WriteHeader(http.StatusNoContent)
		case "GET /api/config/dns/hosts", "GET /api/config/dns/cnameRecords":
			reads.Add(1)
			if r.Header.Get("X-FTL-SID") != sid {
				t.Error("Pi-hole read lacked its session")
			}
			if r.URL.Path == "/api/config/dns/hosts" {
				if cancel := cancelOnRead.Load(); cancel != nil {
					(*cancel)()
					return
				}
				if partial.Load() {
					// Use a JSON escape to exercise the decoded-value check.
					fmt.Fprintf(w, `{"config":{"dns":{"hosts":["192.0.2.9 \u0049%s.example.test"]}}}`, sid[1:])
					return
				}
				fmt.Fprint(w, `{"config":{"dns":{"hosts":["192.0.2.9 files.example.test","2001:db8::40 music.example.test radio.example.test"]}}}`)
			} else if partial.Load() {
				http.Redirect(w, r, "/unexpected", http.StatusFound)
			} else {
				fmt.Fprint(w, `{"config":{"dns":{"cnameRecords":["share.example.test,assets.example.test,files.example.test,180"]}}}`)
			}
		default:
			t.Error("unexpected Pi-hole method or endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tlsServer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	profile := dnsApplianceProfile{ID: "pihole-fixture", ServerID: "dev", Address: "192.0.2.58", Port: 443,
		TLSName: "example.com", CAPEM: string(ca)}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "192.0.2.58:443" {
			t.Errorf("unexpected dial destination %q", address)
			return nil, fmt.Errorf("bad test destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, tlsServer.Listener.Addr().String())
	}
	s := fixture(t)
	if err := s.DB.Table(piholeProfileTable).Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	s.Adapter = adapterFunc(func(ctx context.Context, _ string) (Observation, error) {
		obs := observation()
		obs.PiHole = collectPiHole(ctx, profile, []byte(password), dial)
		return obs, nil
	})
	collect := func(status string) {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != status {
			t.Fatal(run, err)
		}
	}
	collect("succeeded")
	root := resourceID("dev", "pihole_appliance", profile.applianceKey())
	result, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true})
	if err != nil || !strings.Contains(result.Markdown, "configured TTL 180 seconds") ||
		!strings.Contains(result.Markdown, "2001:db8::40") || !strings.Contains(result.Markdown, "assets.example.test") ||
		!slices.ContainsFunc(result.Links, func(link MapLink) bool { return link.Kind == "pihole_alias_target" && link.State == "fresh" }) {
		t.Fatal("missing Pi-hole records and alias evidence", result, err)
	}
	search, err := s.Search(ctx, actor, SearchOptions{Query: "share.example.test", ServerID: "dev", Limit: 20})
	if err != nil || len(search.Items) != 1 || search.Items[0].Kind != "pihole_dns_record" {
		t.Fatal("missing configured alias in search", search, err)
	}
	partial.Store(true)
	collect("partial")
	result, err = s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true})
	if err != nil || strings.Contains(result.Markdown, sid) || !slices.ContainsFunc(result.Resources, func(resource MapResource) bool {
		return resource.Kind == "pihole_dns_record" && resource.DataState == "stale"
	}) {
		t.Fatal("partial discovery leaked a session or retired earlier records", result, err)
	}
	if logins.Load() != 2 || reads.Load() != 4 || signouts.Load() != 2 {
		t.Fatal("unexpected request count or unclosed session")
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	cancelOnRead.Store(&cancel)
	collectPiHole(canceled, profile, []byte(password), dial)
	if signouts.Load() != 3 || reads.Load() != 5 {
		t.Fatal("canceled read left a session open or made an additional read")
	}
	profile.TLSName = "wrong.example.test"
	if invalid := collectPiHole(ctx, profile, []byte(password), dial); invalid.Root != nil || logins.Load() != 3 {
		t.Fatal("credentials reached an unverified endpoint")
	}
}
