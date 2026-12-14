package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type SSHAdapter struct {
	DB   *gorm.DB
	Key  []byte
	Pool *nexusssh.Pool
}
type boundedOutput struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.b.Len()+len(p) > 1<<20 {
		return 0, errors.New("collector output limit")
	}
	return w.b.Write(p)
}
func run(ctx context.Context, client *ssh.Client, command string) (string, error) {
	return runInput(ctx, client, command, nil)
}

func runInput(ctx context.Context, client *ssh.Client, command string, input io.Reader) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	session, err := nexusssh.OpenSession(ctx, client)
	if err != nil {
		return "", err
	}
	defer session.Close()
	output := &boundedOutput{}
	session.Stdout = output
	session.Stderr = &boundedOutput{}
	session.Stdin = input
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			session.Close()
		case <-done:
		}
	}()
	if err := nexusssh.SessionRequest(ctx, session, func() error { return session.Start(command) }); err != nil {
		return "", err
	}
	if err := session.Wait(); err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return output.b.String(), nil
}
func (a *SSHAdapter) Collect(ctx context.Context, serverID string) (Observation, error) {
	var obs Observation
	var server models.Server
	if err := a.DB.First(&server, "id=?", serverID).Error; err != nil {
		return obs, err
	}
	var proxmox proxmoxProfile
	if a.DB.WithContext(ctx).First(&proxmox, "server_id=?", serverID).Error == nil {
		obs.Proxmox.Profile = proxmox.ID
		obs.Proxmox.Topology = proxmox.GuestTopology
		obs.Proxmox.Snapshots = proxmox.GuestSnapshots
	}
	var opnsense opnsenseProfile
	if a.DB.WithContext(ctx).Take(&opnsense, "server_id=?", serverID).Error == nil {
		obs.OPNsense = opnsense.observation()
	}
	policy, err := collectionPolicy(a.DB.WithContext(ctx), serverID)
	if err != nil {
		return obs, err
	}
	hostCommand := `printf '%s\n' "$(hostname)" "$(uname -r)" "$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -c 512)"`
	if policy.PFSenseNetwork {
		obs.PFSenseRevision = policy.Revision
		obs.PFSense.Options = policy.PFSenseSources
		hostCommand = pfsenseHostCommand
	}
	key, err := nexuscrypto.Decrypt(a.Key, server.PrivateKeyEnc)
	if err != nil {
		return obs, err
	}
	defer clear(key)
	client, err := a.Pool.GetContext(ctx, nexusssh.ServerConfig{ID: server.ID, Host: server.Host, Port: server.Port, User: server.Username, PrivKey: key})
	if err != nil {
		return obs, err
	}
	raw, err := run(ctx, client, hostCommand)
	if err != nil {
		return obs, err
	}
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 2 || len(lines) > 3 || len(lines[0]) > 255 || len(lines[1]) > 255 {
		return obs, errors.New("invalid host observation")
	}
	obs.Host = Host{Hostname: clean(lines[0]), Kernel: clean(lines[1])}
	if len(lines) > 2 {
		obs.Host.OS = clean(lines[2])
	}
	obs.HostOK = obs.Host.Hostname != "" && obs.Host.Kernel != ""
	if policy.PFSenseNetwork {
		if server.KnownHostKey != "" {
			read := func(ctx context.Context, command string) (string, error) {
				return run(ctx, client, command)
			}
			if collectPFSenseNetwork(ctx, &obs, read) {
				collectPFSenseAppliance(ctx, &obs.PFSense, read)
			}
		}
	} else {
		collectLinuxHost(ctx, client, policy, &obs)
	}
	var pihole dnsApplianceProfile
	if a.DB.WithContext(ctx).Table(piholeProfileTable).Take(&pihole, "server_id=?", serverID).Error == nil {
		obs.PiHole.Revision = pihole.ID
	}
	var adguard dnsApplianceProfile
	if a.DB.WithContext(ctx).Table(adguardProfileTable).Take(&adguard, "server_id=?", serverID).Error == nil {
		obs.AdGuard.Revision = adguard.ID
	}
	var powerDNS dnsApplianceProfile
	if a.DB.WithContext(ctx).Table(powerDNSProfileTable).Take(&powerDNS, "server_id=?", serverID).Error == nil {
		obs.PowerDNS.Revision = powerDNS.ID
	}
	var tailnetProfiles []tailnetProfile
	if err := a.DB.WithContext(ctx).Where("server_id=?", serverID).Order("provider").Find(&tailnetProfiles).Error; err != nil {
		return obs, err
	}
	for _, profile := range tailnetProfiles {
		obs.Tailnets = append(obs.Tailnets, profile.observation())
	}
	peerIndex := len(obs.Tailnets)
	if policy.TailnetPeers {
		obs.Tailnets = append(obs.Tailnets, tailnetObservation{Source: tailnetClientSource, PolicyRevision: policy.Revision})
	}
	// Each approved appliance has independent requests. Share the time budget
	// so a slow appliance does not delay the rest of the host observation.
	subctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var appliances sync.WaitGroup
	if obs.Proxmox.Profile != "" {
		if token, err := nexuscrypto.DecryptProxmoxToken(a.Key, proxmox.ID, serverID, proxmox.TokenEnc); err == nil {
			appliances.Go(func() {
				defer clear(token)
				obs.Proxmox = collectProxmox(subctx, proxmox, token, client.DialContext)
			})
		}
	}
	if obs.OPNsense.Revision != "" && server.KnownHostKey != "" {
		if credential, err := nexuscrypto.DecryptOPNsenseCredential(a.Key, opnsense.ID, serverID, opnsense.CredentialEnc); err == nil {
			appliances.Go(func() {
				defer clear(credential)
				obs.OPNsense = collectOPNsense(subctx, opnsense, credential, client.DialContext)
			})
		}
	}
	if obs.PiHole.Revision != "" && server.KnownHostKey != "" {
		if password, err := nexuscrypto.DecryptPiHoleCredential(a.Key, pihole.ID, serverID, pihole.CredentialEnc); err == nil {
			appliances.Go(func() {
				defer clear(password)
				obs.PiHole = collectPiHole(subctx, pihole, password, client.DialContext)
			})
		}
	}
	if obs.AdGuard.Revision != "" && server.KnownHostKey != "" {
		if credential, err := nexuscrypto.DecryptAdGuardCredential(a.Key, adguard.ID, serverID, adguard.CredentialEnc); err == nil {
			appliances.Go(func() {
				defer clear(credential)
				obs.AdGuard = collectAdGuard(subctx, adguard, credential, client.DialContext)
			})
		}
	}
	if obs.PowerDNS.Revision != "" && server.KnownHostKey != "" {
		if credential, err := nexuscrypto.DecryptPowerDNSCredential(a.Key, powerDNS.ID, serverID, powerDNS.CredentialEnc); err == nil {
			appliances.Go(func() {
				defer clear(credential)
				obs.PowerDNS = collectPowerDNS(subctx, powerDNS, credential, client.DialContext)
			})
		}
	}
	if server.KnownHostKey != "" {
		for index, profile := range tailnetProfiles {
			credential, err := nexuscrypto.DecryptTailnetCredential(a.Key, profile.ID, profile.binding(), profile.CredentialEnc)
			if err == nil {
				appliances.Go(func() {
					defer clear(credential)
					obs.Tailnets[index] = collectTailnet(subctx, profile, credential, client.DialContext)
				})
			}
		}
		if policy.TailnetPeers {
			appliances.Go(func() {
				if raw, err := run(subctx, client, tailnetStatusCommand); err == nil {
					obs.Tailnets[peerIndex] = collectTailnetClient(raw, policy.Revision)
				}
			})
		}
	}
	appliances.Wait()
	return obs, nil
}

func collectLinuxHost(ctx context.Context, client *ssh.Client, policy Policy, obs *Observation) {
	if raw, err := run(ctx, client, "ss -H -lntu"); err == nil {
		ports, parseErr := parseSockets(raw)
		if parseErr == nil {
			obs.Ports = ports
			obs.SocketsOK = true
		}
	}
	if raw, err := run(ctx, client, serviceCommand); err == nil {
		if units, err := parseServices(raw); err == nil {
			obs.Services = units
			obs.ServicesOK = true
		}
	}
	if raw, err := run(ctx, client, addressCommand); err == nil {
		if interfaces, addresses, err := parseAddresses(raw); err == nil {
			obs.Interfaces, obs.Addresses, obs.AddressesOK = interfaces, addresses, true
		}
	}
	for _, source := range []struct {
		family  int
		command string
		ok      *bool
	}{{4, routes4Command, &obs.Routes4OK}, {6, routes6Command, &obs.Routes6OK}} {
		if raw, err := run(ctx, client, source.command); err == nil {
			if routes, err := parseRoutes(raw, source.family); err == nil {
				obs.Routes = append(obs.Routes, routes...)
				*source.ok = true
			}
		}
	}
	if raw, err := run(ctx, client, blockDevicesCommand); err == nil {
		if devices, err := parseBlockDevices(raw); err == nil {
			obs.BlockDevices, obs.BlockDevicesOK = devices, true
		}
	}
	if raw, err := run(ctx, client, mountsCommand); err == nil {
		if mounts, err := parseMounts(raw); err == nil {
			obs.Mounts, obs.MountsOK = mounts, true
		}
	}
	if raw, err := run(ctx, client, resolversCommand); err == nil {
		if resolvers, err := parseResolvers(raw); err == nil {
			obs.Resolvers, obs.ResolversOK = resolvers, true
		}
	}
	collectDocker(ctx, client, obs)
	collectProxy(ctx, client, obs)
	if policy.PassiveNeighbors {
		obs.Neighbors.Revision = policy.Revision
		subctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if raw, err := run(subctx, client, neighborCommand); err == nil {
			obs.Neighbors.Rows, obs.Neighbors.Complete = parseNeighbors(raw)
		}
		cancel()
	}
}

var containerID = regexp.MustCompile(`^[a-fA-F0-9]{12,64}$`)

const serviceCommand = "LC_ALL=C SYSTEMD_COLORS=0 SYSTEMD_URLIFY=0 systemctl show --all --no-pager --property=Id,LoadState,ActiveState,SubState '*.service'"

var serviceUnitPattern = regexp.MustCompile(`^[A-Za-z0-9:_.@\\-]+\.service$`)
var serviceStatePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

func validService(unit ServiceUnit) bool {
	return len(unit.Unit) <= 255 && serviceUnitPattern.MatchString(unit.Unit) && serviceStatePattern.MatchString(unit.Load) && serviceStatePattern.MatchString(unit.Active) && serviceStatePattern.MatchString(unit.Sub)
}
func parseServices(raw string) ([]ServiceUnit, error) {
	if len(raw) > 1<<20 {
		return nil, errors.New("invalid service collection")
	}
	rows := []ServiceUnit{}
	seen := map[string]bool{}
	for _, block := range strings.Split(strings.TrimSpace(raw), "\n\n") {
		if strings.TrimSpace(block) == "" {
			continue
		}
		values := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				return nil, errors.New("invalid service properties")
			}
			if _, exists := values[key]; exists {
				return nil, errors.New("duplicate service property")
			}
			switch key {
			case "Id", "LoadState", "ActiveState", "SubState":
				values[key] = value
			default:
				return nil, errors.New("unexpected service property")
			}
		}
		unit := ServiceUnit{Unit: values["Id"], Load: values["LoadState"], Active: values["ActiveState"], Sub: values["SubState"]}
		if len(values) != 4 || !validService(unit) || seen[unit.Unit] || len(rows) >= 1000 {
			return nil, errors.New("invalid service unit")
		}
		seen[unit.Unit] = true
		rows = append(rows, unit)
	}
	return rows, nil
}

func parseSockets(raw string) ([]Port, error) {
	result := []Port{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			return nil, errors.New("unsupported socket format")
		}
		protocol := f[0]
		if protocol != "tcp" && protocol != "udp" {
			return nil, errors.New("unsupported socket protocol")
		}
		local := f[4]
		index := strings.LastIndex(local, ":")
		if index < 0 {
			return nil, errors.New("unsupported address")
		}
		address := strings.Trim(local[:index], "[]")
		port, err := strconv.Atoi(local[index+1:])
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid socket port")
		}
		if address != "*" && net.ParseIP(strings.Split(address, "%")[0]) == nil {
			return nil, errors.New("invalid socket address")
		}
		result = append(result, Port{Protocol: protocol, Address: address, Port: port, Exposure: "listener"})
		if len(result) > 10000 {
			return nil, errors.New("too many listeners")
		}
	}
	return result, nil
}
func parseDocker(raw string) ([]Container, []Port, error) {
	containers := []Container{}
	ports := []Port{}
	links := 0
	type binding struct{ HostIP, HostPort string }
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row struct {
			ID, Name, Image, State          string
			ImageID, Health, ComposeProject string
			Networks, Volumes               []string
			Exposed                         map[string]json.RawMessage
			Published                       map[string][]binding
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return nil, nil, err
		}
		if !containerID.MatchString(row.ID) || len(row.Networks) > maxContainerLinks || len(row.Volumes) > maxContainerLinks ||
			!dockerText(strings.TrimPrefix(row.Name, "/"), 255) || !dockerText(row.Image, 1024) ||
			!networkWord.MatchString(row.State) || !networkWord.MatchString(row.Health) {
			return nil, nil, errDockerList
		}
		links += len(row.Networks) + len(row.Volumes)
		if links > maxDockerLinks {
			return nil, nil, errDockerList
		}
		container := Container{
			ID: row.ID, Name: strings.TrimPrefix(row.Name, "/"), Image: row.Image, State: row.State, Health: row.Health,
			ImageID: normalizeImageID(row.ImageID),
		}
		if composeProjectName.MatchString(row.ComposeProject) {
			container.ComposeProject = row.ComposeProject
		}
		for _, id := range row.Networks {
			if dockerNetworkID.MatchString(id) {
				container.networkIDs = append(container.networkIDs, id)
			}
		}
		for _, name := range row.Volumes {
			if dockerObjectName.MatchString(name) {
				container.volumeNames = append(container.volumeNames, name)
			}
		}
		containers = append(containers, container)
		for key := range row.Exposed {
			port, protocol, err := portKey(key)
			if err != nil {
				return nil, nil, err
			}
			ports = append(ports, Port{ContainerID: row.ID, Protocol: protocol, Port: port, TargetPort: port, Exposure: "container_internal"})
		}
		for key, bindings := range row.Published {
			target, protocol, err := portKey(key)
			if err != nil {
				return nil, nil, err
			}
			for _, binding := range bindings {
				port, err := strconv.Atoi(binding.HostPort)
				if err != nil || port < 1 || port > 65535 {
					return nil, nil, errors.New("invalid published port")
				}
				if binding.HostIP != "" && net.ParseIP(binding.HostIP) == nil {
					return nil, nil, errors.New("invalid published address")
				}
				ports = append(ports, Port{ContainerID: row.ID, Protocol: protocol, Address: binding.HostIP, Port: port, TargetPort: target, Exposure: "container_published"})
			}
		}
		if len(containers) > 500 || len(ports) > 10000 {
			return nil, nil, errors.New("Docker observation limit")
		}
	}
	return containers, ports, nil
}
func portKey(value string) (int, string, error) {
	parts := strings.Split(value, "/")
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("invalid port key")
	}
	port, err := strconv.Atoi(parts[0])
	if err != nil || port < 1 || port > 65535 || (parts[1] != "tcp" && parts[1] != "udp" && parts[1] != "sctp") {
		return 0, "", errors.New("invalid port key")
	}
	return port, parts[1], nil
}
