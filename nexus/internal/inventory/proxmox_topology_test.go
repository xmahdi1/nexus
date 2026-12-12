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

func TestProxmoxGuestTopologyThroughVerifiedAPI(t *testing.T) {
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
			fmt.Fprint(w, `{"data":[{"type":"storage","node":"two","storage":"fast.pool","status":"available"}]}`)
		case "/api2/json/nodes/two/qemu/200/config?current=1":
			fmt.Fprint(w, `{"data":{
				"net0":"virtio=00:00:5e:00:53:01,bridge=vmbr0,tag=42",
				"scsi0":"discard=on,file=fast.pool:vm-200-disk-0",
				"scsi1":"/dev/disk/private-fixture",
				"ide2":"local:iso/fixture.iso,media=cdrom",
				"unused0":"other-pool:private-unused-volume",
				"args":"PRIVATE-FIXTURE-OPTION"
			}}`)
		case "/api2/json/nodes/one/lxc/201/config?current=1":
			fmt.Fprint(w, `{"data":{
				"net0":"name=eth0,bridge=vmbr0,ip=192.0.2.19/24",
				"rootfs":"fast.pool:subvol-201-disk-0,size=8G",
				"mp0":"/srv/private-fixture,mp=/data"
			}}`)
		case "/api2/json/nodes/two/qemu/202/config?current=1":
			http.Error(w, "private denied response", http.StatusForbidden)
		default:
			t.Errorf("unexpected API path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()

	profile := proxmoxProfile{ID: "test-profile", TLSName: "example.com", Cluster: true, GuestTopology: true,
		CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw}))}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "127.0.0.1:8006" {
			return nil, fmt.Errorf("unexpected dial destination %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, fixture.Listener.Addr().String())
	}
	result := collectProxmox(context.Background(), profile, []byte(header), dial)
	var attachments []ProxmoxResource
	for _, resource := range result.Resources {
		if resource.source() == proxmoxTopologySource {
			attachments = append(attachments, resource)
		}
	}
	if !result.Topology || result.Complete[proxmoxTopologySource] || len(attachments) != 6 {
		t.Fatal("expected partial collection with two bridges and four slots", result)
	}
	for _, resource := range attachments {
		if resource.GuestID == 202 {
			t.Fatal("config denied by the provider appeared in topology", resource)
		}
	}
	if !slices.ContainsFunc(attachments, func(resource ProxmoxResource) bool {
		return resource.ObjectType == "nic" && resource.Node == "two" && resource.Target == "vmbr0" && resource.VLAN == 42
	}) {
		t.Fatal("missing configured bridge and VLAN", attachments)
	}
	encoded, err := json.Marshal(attachments)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"00:00:5e:00:53:01", "192.0.2.19", "PRIVATE-FIXTURE", "private-fixture", "vm-200-disk-0", "subvol-201-disk-0", "private-unused", secret} {
		if strings.Contains(string(encoded), private) {
			t.Fatal("private configuration made it into an observation")
		}
	}
}

func TestProxmoxGuestRelationshipsKeepUnconfirmedLinksStale(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	actor := authorization.LegacyPrincipal
	profile := proxmoxProfile{ID: "profile", ServerID: "dev", GuestTopology: true, Cluster: true}
	if err := s.DB.Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	node := ProxmoxResource{Node: "one", Name: "one", ObjectType: "node", State: "online"}
	guest := ProxmoxResource{Node: "one", Name: "Media VM", ObjectType: "qemu", GuestID: 200, State: "running"}
	disk := ProxmoxResource{Node: "one", ObjectType: "disk", Name: "scsi0", Slot: "scsi0", GuestID: 200, GuestType: "qemu", Target: "pool", State: "configured"}
	local := ProxmoxResource{Node: "one", Name: "pool", ObjectType: "storage", State: "active"}
	other := ProxmoxResource{Node: "two", Name: "pool", ObjectType: "storage", State: "active"}
	seen := observation()
	seen.Proxmox = proxmoxObservation{Profile: profile.ID, Topology: true, Resources: []ProxmoxResource{node, guest, disk, local, other},
		Complete: map[string]bool{"proxmox-node": true, "proxmox-qemu": true, "proxmox-lxc": true, "proxmox-storage": true, proxmoxTopologySource: true}}
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return seen, nil })
	scan := func() Run {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	diskID := resourceID("dev", "proxmox_disk", disk.key())
	poolID := resourceID("dev", "proxmox_storage", local.key())
	links := func() []Relationship {
		t.Helper()
		page, err := s.Relationships(actor, "dev", "", 200)
		if err != nil {
			t.Fatal(err)
		}
		return page.Items
	}
	if run := scan(); run.Status != "succeeded" {
		t.Fatal(run)
	}
	var targets []Relationship
	for _, link := range links() {
		if link.SourceID == diskID && link.Kind == "configured_proxmox_storage" {
			targets = append(targets, link)
		}
	}
	if len(targets) != 1 || targets[0].TargetID != poolID || targets[0].DataState != "fresh" {
		t.Fatal("storage was not linked on its own node", targets)
	}
	root := resourceID("dev", "proxmox_qemu", guest.key())
	page, err := s.InfrastructureMap(ctx, actor, "dev", root, MapOptions{Depth: 2, Report: true})
	if err != nil || !strings.Contains(page.Markdown, "configured for pool") ||
		!slices.ContainsFunc(page.Links, func(link MapLink) bool { return link.From == diskID && link.To == poolID }) {
		t.Fatal("guest attachment was not mapped and documented", page, err)
	}

	seen.Proxmox.Complete["proxmox-storage"] = false
	seen.Proxmox.Resources = []ProxmoxResource{node, guest, disk}
	if run := scan(); run.Status != "partial" {
		t.Fatal(run)
	}
	if !slices.ContainsFunc(links(), func(link Relationship) bool {
		return link.ID == targets[0].ID && link.DataState == "stale"
	}) {
		t.Fatal("incomplete storage discovery changed prior evidence")
	}
	seen.Proxmox.Complete["proxmox-storage"] = true
	seen.Proxmox.Resources = []ProxmoxResource{node, guest, other}
	if run := scan(); run.Status != "succeeded" {
		t.Fatal(run)
	}
	var old Resource
	if err := s.DB.Take(&old, "id=?", diskID).Error; err != nil || old.DataState != "retired" {
		t.Fatal("completed collection did not retire the removed drive", old, err)
	}
}
