package inventory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/xmahdi1/nexus/internal/authorization"
)

const pfsenseFixtureAddresses = `vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	ether 02:00:5e:10:00:01
	inet 192.0.2.10/24 broadcast 192.0.2.255
	inet6 fe80::10%vtnet0/64 scopeid 0x1
	inet6 2001:db8:0:1::10 prefixlen 64
	status: active
vtnet1: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
	description: Arbitrary interface description
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
	inet 127.0.0.1/8
	inet6 ::1/128
`

const pfsenseFixtureRoutes4 = `Routing tables

Internet:
Destination        Gateway            Flags       Use    Mtu      Netif Expire
default            192.0.2.1          UGS         192   1500     vtnet0
127.0.0.1          link#3             UH           18  16384        lo0
192.0.2.0/24       link#1             U             1   1500     vtnet0
192.0.2.7          02:00:5e:10:00:07  UHS           0   1500     vtnet0     36
198.51.100.0/24    127.0.0.1          USB           0                lo0
`

const pfsenseFixtureRoutes6 = `Routing tables

Internet6:
Destination                       Gateway                    Flags       Nhop    Mtu      Netif Expire
default                           fe80::1%vtnet0             UGS           10            vtnet0
fe80::%vtnet0/64                  link#1                     U              1   1500     vtnet0
2001:db8:0:1::/64                 link#1                     U              1   1500     vtnet0
fe80::10%vtnet0/128               link#1                     UHS            1  16384        lo0
`

func TestPFSenseParsesNumericObservations(t *testing.T) {
	interfaces, addresses, err := parsePFSenseAddresses(pfsenseFixtureAddresses)
	if err != nil || len(interfaces) != 3 || len(addresses) != 5 || interfaces[0].State != "UP" || interfaces[1].State != "DOWN" ||
		addresses[1].Address != "fe80::10" || addresses[1].Scope != "link" || addresses[3].Scope != "host" {
		t.Fatal(interfaces, addresses, err)
	}
	ipv4, err := parsePFSenseRoutes(pfsenseFixtureRoutes4, 4)
	if err != nil || len(ipv4) != 5 || ipv4[0].Destination != "0.0.0.0/0" || ipv4[0].Gateway != "192.0.2.1" ||
		ipv4[3].Gateway != "" || ipv4[4].Type != "blackhole" || ipv4[4].Gateway != "" {
		t.Fatal(ipv4, err)
	}
	ipv6, err := parsePFSenseRoutes(pfsenseFixtureRoutes6, 6)
	if err != nil || len(ipv6) != 4 || ipv6[0].Destination != "::/0" || ipv6[0].Gateway != "fe80::1" || ipv6[1].Destination != "fe80::/64" ||
		ipv6[3].DestinationZone != "vtnet0" || ipv6[3].InterfaceName != "lo0" {
		t.Fatal(ipv6, err)
	}
	for _, raw := range []string{"permission denied", "Routing tables\nInternet6:", pfsenseFixtureRoutes4,
		strings.ReplaceAll(pfsenseFixtureRoutes6, "fe80::1%vtnet0", "fe80::1%vtnet1")} {
		if _, err := parsePFSenseRoutes(raw, 6); err == nil {
			t.Fatal("accepted an incomplete or invalid route snapshot")
		}
	}
	if routes, err := parsePFSenseRoutes("Routing tables\n", 6); err != nil || len(routes) != 0 {
		t.Fatal("valid empty route snapshot rejected", err)
	}
}

func TestPFSenseInventoryReportsAndPreservesIncompleteSources(t *testing.T) {
	const actor = authorization.LegacyPrincipal
	s := fixture(t)
	p := Policy{ServerID: "dev", ActorID: actor, PFSenseNetwork: true, PFSenseSources: PFSenseSources{Unbound: true, Filter: true},
		Revision: 1, IntervalMinutes: 60, FreshnessMinutes: 15}
	if err := s.DB.Create(&p).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stage := 0
	s.Adapter = adapterFunc(func(ctx context.Context, _ string) (Observation, error) {
		obs := Observation{Host: Host{Hostname: "fixture-fw", Kernel: "16.0-CURRENT"}, HostOK: true, PFSenseRevision: 1}
		read := func(_ context.Context, command string) (string, error) {
			switch command {
			case pfsenseIdentityCommand:
				return "2.9.2-RELEASE\n", nil
			case pfsenseAddressCommand:
				return pfsenseFixtureAddresses, nil
			case pfsenseRoutes4Command:
				return pfsenseFixtureRoutes4, nil
			case pfsenseRoutes6Command:
				if stage == 1 {
					return "", errors.New("fixture permission denied")
				}
				return pfsenseFixtureRoutes6, nil
			case pfsenseUnboundCommand:
				return "local-data: \"media.example.test. A 192.0.2.20\"\n", nil
			case pfsenseFilterCommand:
				if stage == 1 {
					return "", errors.New("fixture PF device unavailable")
				}
				return "block drop in inet all label \"private rule name\" ridentifier 1000000103\n", nil
			default:
				t.Fatal("unexpected command", command)
				return "", nil
			}
		}
		if collectPFSenseNetwork(ctx, &obs, read) {
			obs.PFSense.Options = p.PFSenseSources
			collectPFSenseAppliance(ctx, &obs.PFSense, read)
		}
		if stage == 2 {
			if err := s.DB.Model(&Policy{}).Where("server_id='dev'").Update("revision", 2).Error; err != nil {
				t.Fatal(err)
			}
		}
		return obs, nil
	})
	refresh := func(status string) Snapshot {
		t.Helper()
		run, err := s.Discover(ctx, actor, "dev")
		if err != nil || run.Status != status {
			t.Fatal(run, err)
		}
		snapshot, err := s.Read(actor, "dev")
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	snapshot := refresh("succeeded")
	if len(snapshot.Sources) != 6 || !slices.ContainsFunc(snapshot.Sources, func(row SourceResult) bool {
		return row.Source == pfsenseRoutes6Source && row.Status == "ok"
	}) {
		t.Fatal("incorrect collector coverage", snapshot.Sources)
	}
	host := resourceID("dev", "host", "registered-host")
	mapped, err := s.InfrastructureMap(ctx, actor, "dev", host, MapOptions{Depth: 3, Report: true})
	if err != nil || !strings.Contains(mapped.Markdown, "media.example.test") ||
		!strings.Contains(mapped.Markdown, "Rule 1") || strings.Contains(mapped.Markdown, "private rule name") {
		t.Fatal("appliance report is missing typed facts or leaking a private label", err)
	}
	root := resourceID("dev", "interface", "vtnet0")
	impact, err := s.Impact(ctx, actor, "dev", root, "", 25)
	if err != nil || len(impact.Items) == 0 || !impact.Supported || slices.Contains(impact.Warnings, "source_unavailable") {
		t.Fatal("pfSense topology is missing or has Linux source requirements", impact, err)
	}
	stage = 1
	snapshot = refresh("partial")
	state := func(source, want string) bool {
		return slices.ContainsFunc(snapshot.Items, func(item Item) bool {
			return item.Resource.Source == source && item.Resource.DataState == want
		})
	}
	if !state(pfsenseRoutes6Source, "stale") || !state(pfsenseRoutes4Source, "fresh") ||
		!state(pfsenseFilterSource, "stale") || !state(pfsenseUnboundSource, "fresh") {
		t.Fatal("a denied read changed a sibling source's freshness")
	}
	stage = 2
	snapshot = refresh("partial")
	if state(pfsenseRoutes6Source, "fresh") || state(pfsenseRoutes4Source, "fresh") ||
		state(pfsenseAddressSource, "fresh") || state(pfsenseUnboundSource, "fresh") || state(pfsenseFilterSource, "fresh") {
		t.Fatal("collection published after the policy revision changed")
	}
}
