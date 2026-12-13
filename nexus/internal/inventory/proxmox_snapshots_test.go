package inventory

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestProxmoxSnapshotDiscoveryUsesScopedReadOnlyAPI(t *testing.T) {
	raw := make([]byte, 16)
	rand.Read(raw)
	secret := fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
	header := "PVEAPIToken=test@pve!scope=" + secret
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != header {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		switch r.URL.RequestURI() {
		case "/api2/json/cluster/resources?type=node":
			fmt.Fprint(w, `{"data":[{"type":"node","node":"one","status":"online"},{"type":"node","node":"two","status":"online"}]}`)
		case "/api2/json/cluster/resources?type=vm":
			fmt.Fprint(w, `{"data":[{"type":"qemu","node":"two","vmid":200,"status":"running"},{"type":"lxc","node":"one","vmid":201,"status":"running"},{"type":"qemu","node":"two","vmid":202,"status":"stopped"}]}`)
		case "/api2/json/cluster/resources?type=storage":
			fmt.Fprint(w, `{"data":[]}`)
		case "/api2/json/nodes/two/qemu/200/snapshot":
			fmt.Fprint(w, `{"data":[
				{"name":"before","description":"PRIVATE-FIXTURE-DESCRIPTION","snaptime":1700000000,"vmstate":0},
				{"name":"upgrade","parent":"before","snaptime":"1700000010","vmstate":true},
				{"name":"current","parent":"upgrade","digest":"PRIVATE-FIXTURE-DIGEST","running":1}
			]}`)
		case "/api2/json/nodes/one/lxc/201/snapshot":
			fmt.Fprint(w, `{"data":[{"name":"before","snaptime":1700000020},{"name":"current","parent":"before"}]}`)
		case "/api2/json/nodes/two/qemu/202/snapshot":
			http.Error(w, "private denied response", http.StatusForbidden)
		default:
			t.Errorf("unexpected API path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()
	profile := proxmoxProfile{ID: "test-profile", TLSName: "example.com", Cluster: true, GuestSnapshots: true,
		CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw}))}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "127.0.0.1:8006" {
			return nil, fmt.Errorf("unexpected dial destination %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, fixture.Listener.Addr().String())
	}
	result := collectProxmox(context.Background(), profile, []byte(header), dial)
	var snapshots []ProxmoxResource
	for _, resource := range result.Resources {
		if resource.ObjectType == "snapshot" {
			snapshots = append(snapshots, resource)
		}
	}
	if !result.Snapshots || result.Complete[proxmoxSnapshotSource] || len(snapshots) != 3 {
		t.Fatal("wanted a partial scan with three snapshots", result)
	}
	for i, resource := range snapshots {
		if resource.GuestID == 202 || resource.Name == "current" {
			t.Fatal("unexpected snapshot", resource)
		}
		for _, other := range snapshots[:i] {
			if other.key() == resource.key() {
				t.Fatal("snapshot names collided across different guests", snapshots)
			}
		}
	}
	if !slices.ContainsFunc(snapshots, func(snapshot ProxmoxResource) bool {
		return snapshot.Name == "upgrade" && snapshot.SnapshotParent == "before" && snapshot.SnapshotBase &&
			snapshot.SnapshotMemory && snapshot.SnapshotTime == 1700000010
	}) {
		t.Fatal("missing snapshot facts", snapshots)
	}
	encoded, err := json.Marshal(snapshots)
	if err != nil || strings.Contains(string(encoded), "PRIVATE-FIXTURE") || strings.Contains(string(encoded), secret) {
		t.Fatal("private fields made it into an observation", err)
	}
}

func TestProxmoxSnapshotAncestryRejectsCyclesAndMissingParents(t *testing.T) {
	guest := ProxmoxResource{Node: "one", ObjectType: "qemu", GuestID: 200}
	result, complete := proxmoxGuestSnapshots(guest, []proxmoxSnapshotRow{
		{Name: "first", Parent: "second"},
		{Name: "second", Parent: "first"},
		{Name: "third", Parent: "missing"},
		{Name: "current", Parent: "missing"},
	}, func(string) bool { return false })
	if complete || len(result) != 3 {
		t.Fatal("ambiguous ancestry should be partial", result, complete)
	}
	for _, resource := range result {
		if resource.SnapshotParent != "" || resource.SnapshotBase {
			t.Fatal("unconfirmed ancestry was published", resource)
		}
	}
}

func TestProxmoxSnapshotInventoryLinksAndRetirement(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	actor := authorization.LegacyPrincipal
	if err := s.DB.Create(&proxmoxProfile{ID: "profile", ServerID: "dev", GuestSnapshots: true}).Error; err != nil {
		t.Fatal(err)
	}
	guest := ProxmoxResource{Node: "one", ObjectType: "qemu", Name: "Media VM", GuestID: 200, State: "running"}
	parent := ProxmoxResource{Node: "one", ObjectType: "snapshot", GuestID: 200, GuestType: "qemu", Name: "before", State: "reported"}
	child := parent
	child.Name, child.SnapshotParent, child.SnapshotBase = "upgrade", "before", true
	seen := observation()
	seen.Proxmox = proxmoxObservation{Profile: "profile", Snapshots: true, Resources: []ProxmoxResource{guest, parent, child},
		Complete: map[string]bool{"proxmox-node": true, "proxmox-qemu": true, "proxmox-lxc": true, "proxmox-storage": true, proxmoxSnapshotSource: true}}
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return seen, nil })
	scan := func(status string) {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != status {
			t.Fatal(run, err)
		}
	}
	scan("succeeded")
	root := resourceID("dev", "proxmox_qemu", guest.key())
	parentID := resourceID("dev", "proxmox_snapshot", parent.key())
	childID := resourceID("dev", "proxmox_snapshot", child.key())
	page, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 3, Report: true})
	if err != nil || !strings.Contains(page.Markdown, "current guest base") ||
		!slices.ContainsFunc(page.Links, func(link MapLink) bool {
			return link.From == childID && link.To == parentID && link.Kind == "proxmox_snapshot_parent"
		}) {
		t.Fatal("snapshot ancestry missing from map or report", page, err)
	}
	seen.Proxmox.Resources = []ProxmoxResource{guest}
	state := func(want string) {
		t.Helper()
		var saved Resource
		if err := s.DB.Take(&saved, "id=?", childID).Error; err != nil || saved.DataState != want {
			t.Fatal(saved.DataState, want, err)
		}
	}
	seen.Proxmox.Complete[proxmoxSnapshotSource] = false
	scan("partial")
	state("stale")
	seen.Proxmox.Complete[proxmoxSnapshotSource] = true
	scan("succeeded")
	state("retired")
}
