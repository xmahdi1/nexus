package inventory

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestImpactDirectionsUseActualCollectorRelationships(t *testing.T) {
	s := fixture(t)
	obs := observation()
	obs.Services = []ServiceUnit{{Unit: "ssh.service", Load: "loaded", Active: "active", Sub: "running"}}
	obs.Interfaces = []NetworkInterface{{Name: "eth0", MTU: 1500, State: "UP"}}
	obs.Addresses = []NetworkAddress{{InterfaceName: "eth0", Address: "192.0.2.10", PrefixLength: 24, Scope: "global"}}
	obs.Routes = []NetworkRoute{{Destination: "default", InterfaceName: "eth0", Gateway: "192.0.2.1", Family: 4, Type: "unicast"}, {Destination: "::/0", InterfaceName: "eth0", Gateway: "2001:db8::1", Family: 6, Type: "unicast"}}
	obs.BlockDevices = []BlockDevice{{Name: "vda1", Type: "part", DeviceNumber: "254:1", SizeBytes: 1024}}
	obs.Mounts = []Mount{{Target: "/srv/data", FilesystemType: "ext4", DeviceNumber: "254:1"}}
	obs.DockerNetworks = []DockerNetwork{{ID: strings.Repeat("b", 64), Name: "app_net", Driver: "bridge", Scope: "local"}}
	obs.DockerVolumes = []DockerVolume{{Name: "db_data", Driver: "local", Scope: "local"}}
	obs.DockerImages = []DockerImage{{ID: "sha256:" + strings.Repeat("c", 64), References: []string{"db:1"}}}
	obs.Containers[0].ImageID = obs.DockerImages[0].ID
	obs.Containers[0].networkIDs = []string{obs.DockerNetworks[0].ID}
	obs.Containers[0].volumeNames = []string{obs.DockerVolumes[0].Name}
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return obs, nil })
	if _, err := s.Discover(context.Background(), authorization.LegacyPrincipal, "dev"); err != nil {
		t.Fatal(err)
	}
	id := func(kind, key string) string { return resourceID("dev", kind, key) }
	container := id("container", obs.Containers[0].ID)
	iface := id("interface", "eth0")
	device := id("block_device", "vda1")
	network := id("docker_network", obs.DockerNetworks[0].ID)
	volume := id("docker_volume", "db_data")
	image := id("docker_image", obs.DockerImages[0].ID)
	mount := id("mount", obs.Mounts[0].key())
	route4, route6 := id("route", obs.Routes[0].key()), id("route", obs.Routes[1].key())
	want := map[string]map[string]string{
		id("host", "registered-host"): {container: "runs", id("service", "ssh.service"): "manages", id("port", portNaturalKey(obs.Ports[0])): "listens", iface: "has_interface", route4: "has_route", route6: "has_route", device: "has_device", mount: "has_mount", network: "has_docker_network", volume: "has_docker_volume", image: "has_docker_image"},
		container:                     {id("port", portNaturalKey(obs.Ports[1])): "exposes"},
		iface:                         {id("address", obs.Addresses[0].key()): "has_address", route4: "uses_interface", route6: "uses_interface"},
		device:                        {mount: "uses_device"},
		network:                       {container: "attached_to_network"},
		volume:                        {container: "mounts_volume"},
		image:                         {container: "uses_image"},
	}
	counts := func() map[string]int64 {
		t.Helper()
		result := map[string]int64{}
		for _, table := range []string{"inventory_resources", "inventory_relationships", "inventory_changes", "discovery_runs"} {
			var count int64
			if err := s.DB.Table(table).Count(&count).Error; err != nil {
				t.Fatal(err)
			}
			result[table] = count
		}
		return result
	}
	before := counts()
	for provider, dependents := range want {
		page, err := s.Impact(context.Background(), authorization.LegacyPrincipal, "dev", provider, "", 100)
		if err != nil || !page.Supported || len(page.Items) != len(dependents) || len(page.Warnings) != 0 {
			t.Fatalf("provider %s: %+v %v", provider, page, err)
		}
		for _, row := range page.Items {
			if dependents[row.Dependent.ID] != row.Relationship.Kind || row.Relationship.Evidence.Confidence != "observed" {
				t.Fatalf("wrong direction: %+v", row)
			}
		}
	}
	for table, count := range counts() {
		if count != before[table] {
			t.Fatal("preview wrote inventory", table)
		}
	}
	obs.DockerVolumesOK = false
	obs.DockerVolumes = nil
	if _, err := s.Discover(context.Background(), authorization.LegacyPrincipal, "dev"); err != nil {
		t.Fatal(err)
	}
	page, err := s.Impact(context.Background(), authorization.LegacyPrincipal, "dev", volume, "", 100)
	if err != nil || len(page.Items) != 1 || page.Items[0].Relationship.DataState != "stale" || page.Items[0].Relationship.Evidence.Confidence != "observed" || !slices.Contains(page.Warnings, "source_unavailable") {
		t.Fatal("partial collection lost prior evidence or implied fresh coverage", page, err)
	}
}
