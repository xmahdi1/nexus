package inventory

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	tailnetClientSource  = "tailscale-client-peers"
	tailnetStatusCommand = "tailscale status --json"
	maxTailnetDevices    = 1000
	maxTailnetReplyBytes = 2 << 20
)

var (
	tailnetStableID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	tailnetTag      = regexp.MustCompile(`^tag:[A-Za-z][A-Za-z0-9-]{0,62}$`)
)

type TailnetResource struct {
	Provider  string     `json:"provider"`
	Network   string     `json:"network,omitempty"`
	DNSName   string     `json:"dnsName,omitempty"`
	Addresses []string   `gorm:"serializer:json" json:"addresses,omitempty"`
	Tags      []string   `gorm:"serializer:json" json:"tags,omitempty"`
	Status    string     `json:"status,omitempty"`
	Approval  string     `json:"approval,omitempty"`
	LastSeen  *time.Time `json:"lastSeen,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

type tailnetResourceRow struct {
	ResourceID string
	TailnetResource
}

func (tailnetResourceRow) TableName() string { return "inventory_tailnet_resources" }

type tailnetDevice struct {
	ID, Name string
	Details  TailnetResource
}

type tailnetObservation struct {
	Source, Revision, Key, Name string
	PolicyRevision              int
	Root                        *TailnetResource
	Devices                     []tailnetDevice
}

func (obs tailnetObservation) kinds() (root, device string) {
	if obs.Source == tailnetClientSource {
		return "tailnet_client", "tailnet_peer"
	}
	return "tailnet", "tailnet_device"
}

func (p tailnetProfile) observation() tailnetObservation {
	return tailnetObservation{Source: p.Provider.source(), Revision: p.ID, Key: p.networkKey()}
}

func collectTailnet(ctx context.Context, p tailnetProfile, credential []byte, dial func(context.Context, string, string) (net.Conn, error)) tailnetObservation {
	obs := p.observation()
	secret := string(credential)
	if !p.Provider.valid() || !validTailnetCredential(secret) {
		return obs
	}
	if p.Provider == Tailscale {
		// OAuth credentials are only ever sent to the public provider endpoint.
		if p.Address != "api.tailscale.com" || p.Port != 443 || p.TLSName != p.Address || p.CAPEM != "" ||
			!tailnetName.MatchString(p.Tailnet) || !tailnetClientID.MatchString(p.ClientID) {
			return obs
		}
	} else if _, valid := validInventoryEndpoint(p.Address, p.Port, p.TLSName, p.CAPEM, false); !valid {
		return obs
	}
	client, err := inventoryHTTPSClient(p.CAPEM, p.TLSName, p.endpoint(), dial)
	if err != nil {
		return obs
	}
	return readTailnet(ctx, p, secret, client)
}

func readTailnet(ctx context.Context, p tailnetProfile, secret string, client *http.Client) tailnetObservation {
	obs := p.observation()
	base := url.URL{Scheme: "https", Host: p.endpoint()}
	bearer := secret
	var rows []tailnetDevice
	secretLower := strings.ToLower(secret)
	redact := func(values ...string) bool {
		bearerLower := strings.ToLower(bearer)
		for _, value := range values {
			value = strings.ToLower(value)
			if strings.Contains(value, secretLower) || strings.Contains(value, bearerLower) {
				return true
			}
		}
		return false
	}
	switch p.Provider {
	case Tailscale:
		base.Path = "/api/v2/oauth/token"
		bearer = tailscaleAccessToken(ctx, client, base.String(), p.ClientID, secret)
		if bearer == "" {
			return obs
		}
		base.Path = "/api/v2/tailnet/" + p.Tailnet + "/devices"
		var reply struct{ Devices []tailscaleDevice }
		if !tailnetGet(ctx, client, base.String(), bearer, &reply) || reply.Devices == nil || len(reply.Devices) > maxTailnetDevices {
			return obs
		}
		for _, row := range reply.Devices {
			facts := TailnetResource{Provider: "Tailscale", Addresses: row.Addresses, Tags: row.Tags,
				Status: tailnetStatus(row.ConnectedToControl), LastSeen: tailnetTime(row.LastSeen)}
			if row.Authorized != nil {
				facts.Approval = "Awaiting approval"
				if *row.Authorized {
					facts.Approval = "Approved"
				}
			}
			if !row.KeyExpiryDisabled {
				facts.ExpiresAt = tailnetTime(row.Expires)
			}
			device, valid := normalizeTailnetDevice(row.ID, row.Name, row.Hostname, facts, redact)
			if !valid || invalidTailnetTime(row.LastSeen, facts.LastSeen) || !row.KeyExpiryDisabled && invalidTailnetTime(row.Expires, facts.ExpiresAt) {
				return obs
			}
			rows = append(rows, device)
		}
		if redact(p.Tailnet) {
			return obs
		}
		obs.Name = "Tailscale · " + p.Tailnet
		obs.Root = &TailnetResource{Provider: "Tailscale", Network: p.Tailnet}
	case Headscale:
		base.Path = "/api/v1/node"
		var reply struct{ Nodes []headscaleNode }
		if !tailnetGet(ctx, client, base.String(), bearer, &reply) || reply.Nodes == nil || len(reply.Nodes) > maxTailnetDevices {
			return obs
		}
		for _, row := range reply.Nodes {
			facts := TailnetResource{Provider: "Headscale", Addresses: row.IPAddresses, Tags: row.Tags,
				Status: tailnetStatus(row.Online), LastSeen: tailnetTime(row.LastSeen), ExpiresAt: tailnetTime(row.Expiry)}
			device, valid := normalizeTailnetDevice(row.ID, row.GivenName, row.Name, facts, redact)
			if !valid || invalidTailnetTime(row.LastSeen, facts.LastSeen) || invalidTailnetTime(row.Expiry, facts.ExpiresAt) {
				return obs
			}
			rows = append(rows, device)
		}
		if redact(p.TLSName) {
			return obs
		}
		obs.Name = "Headscale · " + p.TLSName
		obs.Root = &TailnetResource{Provider: "Headscale", Network: p.TLSName}
	}
	if !uniqueTailnetDevices(rows) {
		obs.Root = nil
		return obs
	}
	obs.Devices = rows
	return obs
}

type tailscaleDevice struct {
	ID, Name, Hostname, LastSeen, Expires string
	Addresses, Tags                       []string
	Authorized, ConnectedToControl        *bool
	KeyExpiryDisabled                     bool
}

type headscaleNode struct {
	ID, Name, GivenName, LastSeen, Expiry string
	IPAddresses, Tags                     []string
	Online                                *bool
}

func tailscaleAccessToken(ctx context.Context, client *http.Client, endpoint, clientID, credential string) string {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"devices:core:read"},
		"client_id": {clientID}, "client_secret": {credential}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var reply struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if !tailnetJSON(client, req, &reply) || !strings.EqualFold(reply.TokenType, "bearer") || !validTailnetCredential(reply.AccessToken) {
		return ""
	}
	return reply.AccessToken
}

func tailnetGet(ctx context.Context, client *http.Client, endpoint, bearer string, reply any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	return tailnetJSON(client, req, reply)
}

func tailnetJSON(client *http.Client, req *http.Request, reply any) bool {
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTailnetReplyBytes+1))
	defer clear(body)
	return err == nil && len(body) <= maxTailnetReplyBytes && json.Unmarshal(body, reply) == nil
}

func tailnetStatus(online *bool) string {
	if online == nil {
		return "Unknown"
	}
	if *online {
		return "Online"
	}
	return "Offline"
}

func tailnetTime(value string) *time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() {
		return nil
	}
	t := parsed.UTC()
	return &t
}

func invalidTailnetTime(raw string, parsed *time.Time) bool {
	return raw != "" && raw != "0001-01-01T00:00:00Z" && parsed == nil
}

func normalizeTailnetDevice(id, primary, fallback string, facts TailnetResource, sensitive func(...string) bool) (tailnetDevice, bool) {
	if !tailnetStableID.MatchString(id) || sensitive(id, primary, fallback) || len(facts.Addresses) > 16 || len(facts.Tags) > 64 {
		return tailnetDevice{}, false
	}
	var addresses []string
	for _, raw := range facts.Addresses {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || sensitive(raw) {
			return tailnetDevice{}, false
		}
		addresses = append(addresses, ip.Unmap().String())
	}
	tags := slices.Clone(facts.Tags)
	for _, tag := range tags {
		if !tailnetTag.MatchString(tag) || sensitive(tag) {
			return tailnetDevice{}, false
		}
	}
	slices.Sort(addresses)
	slices.Sort(tags)
	facts.Addresses, facts.Tags = slices.Compact(addresses), slices.Compact(tags)
	for _, raw := range []string{primary, fallback} {
		name := normalizedInventoryDNSName(raw)
		if name != "" && !strings.HasPrefix(name, "*.") {
			facts.DNSName = name
			break
		}
	}
	name := facts.DNSName
	if name == "" {
		name = "Device"
		if len(facts.Addresses) != 0 {
			name = facts.Addresses[0]
		}
	}
	return tailnetDevice{ID: hash(id), Name: name, Details: facts}, true
}

func uniqueTailnetDevices(devices []tailnetDevice) bool {
	seen := make(map[string]bool, len(devices))
	for _, device := range devices {
		if seen[device.ID] {
			return false
		}
		seen[device.ID] = true
	}
	slices.SortFunc(devices, func(a, b tailnetDevice) int { return strings.Compare(a.ID, b.ID) })
	return true
}

func collectTailnetClient(raw string, revision int) tailnetObservation {
	obs := tailnetObservation{Source: tailnetClientSource, PolicyRevision: revision}
	type peer struct {
		ID, DNSName, HostName, LastSeen string
		TailscaleIPs, Tags              []string
		Online, InNetworkMap            *bool
		ShareeNode                      bool
	}
	var status struct {
		BackendState   string
		Self           *peer
		CurrentTailnet *struct{ MagicDNSSuffix string }
		Peer           json.RawMessage
	}
	if json.Unmarshal([]byte(raw), &status) != nil || status.BackendState != "Running" || status.Self == nil ||
		status.CurrentTailnet == nil || len(status.Peer) == 0 {
		return obs
	}
	var peers map[string]*peer
	if json.Unmarshal(status.Peer, &peers) != nil || len(peers) > maxTailnetDevices {
		return obs
	}
	const provider = "Tailscale client"
	sensitive := func(...string) bool { return false }
	makeDevice := func(row *peer) (tailnetDevice, bool) {
		facts := TailnetResource{Provider: provider, Addresses: row.TailscaleIPs, Tags: row.Tags,
			Status: tailnetStatus(row.Online), LastSeen: tailnetTime(row.LastSeen)}
		if invalidTailnetTime(row.LastSeen, facts.LastSeen) {
			return tailnetDevice{}, false
		}
		return normalizeTailnetDevice(row.ID, row.DNSName, row.HostName, facts, sensitive)
	}
	client, valid := makeDevice(status.Self)
	if !valid || len(client.Details.Addresses) == 0 {
		return obs
	}
	var devices []tailnetDevice
	for _, row := range peers {
		if row == nil {
			return obs
		}
		if row.ShareeNode || row.InNetworkMap != nil && !*row.InNetworkMap {
			continue
		}
		device, valid := makeDevice(row)
		if !valid || device.ID == client.ID {
			return obs
		}
		devices = append(devices, device)
	}
	if !uniqueTailnetDevices(devices) {
		return obs
	}
	client.Details.Network = normalizedInventoryDNSName(status.CurrentTailnet.MagicDNSSuffix)
	obs.Key = hash(client.ID + "\x00" + client.Details.Network)
	obs.Name = "Tailscale client · " + client.Name
	obs.Root, obs.Devices = &client.Details, devices
	return obs
}
