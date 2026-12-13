package inventory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"gorm.io/gorm"
)

const maxProxmoxRows = 256

var proxmoxSources = [...]string{"proxmox-node", "proxmox-qemu", "proxmox-lxc", "proxmox-storage"}
var ErrProxmoxProfile = errors.New("invalid Proxmox settings")
var ErrProxmoxChanged = errors.New("Proxmox settings changed")

var (
	proxmoxNode     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	proxmoxTLSName  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
	proxmoxTokenID  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}@[a-zA-Z0-9._-]{1,32}![a-zA-Z0-9._-]{1,64}$`)
	proxmoxSecret   = regexp.MustCompile(`^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)
	proxmoxGuestUID = regexp.MustCompile(`^[a-z2-7]{20}$`)
)

type proxmoxProfile struct {
	ID             string
	ServerID       string
	Node           string
	Cluster        bool `gorm:"column:cluster_scope"`
	GuestTopology  bool
	GuestSnapshots bool
	TLSName        string `gorm:"column:tls_name"`
	CAPEM          string `gorm:"column:ca_pem"`
	TokenEnc       string
	CreatedAt      time.Time
}

func (proxmoxProfile) TableName() string { return "proxmox_inventory_profiles" }

type ProxmoxSettings struct {
	Node           string `json:"node"`
	Cluster        bool   `json:"cluster"`
	GuestTopology  *bool  `json:"guestTopology"`
	GuestSnapshots *bool  `json:"guestSnapshots"`
	TLSName        string `json:"tlsName"`
	CAPEM          string `json:"caPem"`
	KeepCA         bool   `json:"keepCa"`
	TokenID        string `json:"tokenId"`
	Secret         string `json:"secret"`
	Revision       string `json:"revision"`
}

type ProxmoxProfileView struct {
	Node           string `json:"node,omitempty"`
	Cluster        bool   `json:"cluster"`
	GuestTopology  bool   `json:"guestTopology"`
	GuestSnapshots bool   `json:"guestSnapshots"`
	TLSName        string `json:"tlsName,omitempty"`
	Revision       string `json:"revision,omitempty"`
	Configured     bool   `json:"configured"`
	CustomCA       bool   `json:"customCa"`
}

func (profile proxmoxProfile) view() ProxmoxProfileView {
	return ProxmoxProfileView{Node: profile.Node, Cluster: profile.Cluster, GuestTopology: profile.GuestTopology, GuestSnapshots: profile.GuestSnapshots,
		TLSName: profile.TLSName, Revision: profile.ID, Configured: profile.ID != "", CustomCA: profile.CAPEM != ""}
}

func proxmoxRoots(source string) (*x509.CertPool, error) {
	if source == "" {
		return nil, nil
	}
	if len(source) > 24<<10 {
		return nil, ErrProxmoxProfile
	}
	pool := x509.NewCertPool()
	data := []byte(strings.TrimSpace(source))
	for len(data) != 0 {
		if !strings.HasPrefix(string(data), "-----BEGIN CERTIFICATE-----") {
			return nil, ErrProxmoxProfile
		}
		cert, tail := pem.Decode(data)
		if cert == nil || cert.Type != "CERTIFICATE" || len(cert.Headers) != 0 {
			return nil, ErrProxmoxProfile
		}
		parsed, err := x509.ParseCertificate(cert.Bytes)
		if err != nil || !parsed.IsCA {
			return nil, ErrProxmoxProfile
		}
		pool.AddCert(parsed)
		data = []byte(strings.TrimSpace(string(tail)))
	}
	if strings.TrimSpace(source) == "" {
		return nil, ErrProxmoxProfile
	}
	return pool, nil
}

func (s *Service) proxmoxAllowed(db *gorm.DB, access *auth.Access, server string) bool {
	if !access.AuthorizedNow() || !s.enabledNow(db) {
		return false
	}
	grants := authorization.New(db)
	protected, err := grants.Protected(server)
	return err == nil && (!protected || access.RecentMFA()) &&
		grants.All(access.User.ID, server, "inventory.read", "inventory.edit", "inventory.discover", "secrets.use", "secrets.rotate")
}

func (s *Service) ProxmoxProfile(access *auth.Access, server string) (ProxmoxProfileView, error) {
	if !s.proxmoxAllowed(s.DB, access, server) {
		return ProxmoxProfileView{}, authorization.ErrDenied
	}
	var profile proxmoxProfile
	err := s.DB.First(&profile, "server_id=?", server).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = nil
	}
	if !s.proxmoxAllowed(s.DB, access, server) {
		return ProxmoxProfileView{}, authorization.ErrDenied
	}
	return profile.view(), err
}

func (s *Service) ChangeProxmox(access *auth.Access, server string, input *ProxmoxSettings, key []byte, revision string) (ProxmoxProfileView, error) {
	if !s.proxmoxAllowed(s.DB, access, server) || len(key) != 32 {
		return ProxmoxProfileView{}, authorization.ErrDenied
	}
	var profile proxmoxProfile
	if input != nil {
		if (!input.Cluster && !proxmoxNode.MatchString(input.Node)) || (input.Cluster && input.Node != "") ||
			(!proxmoxTLSName.MatchString(input.TLSName) && net.ParseIP(input.TLSName) == nil) ||
			!proxmoxTokenID.MatchString(input.TokenID) || !proxmoxSecret.MatchString(input.Secret) {
			return ProxmoxProfileView{}, ErrProxmoxProfile
		}
		if input.KeepCA && input.CAPEM != "" {
			return ProxmoxProfileView{}, ErrProxmoxProfile
		}
		if _, err := proxmoxRoots(input.CAPEM); err != nil {
			return ProxmoxProfileView{}, err
		}
		id, err := audit.NewID()
		if err != nil {
			return ProxmoxProfileView{}, err
		}
		authHeader := []byte("PVEAPIToken=" + input.TokenID + "=" + input.Secret)
		defer clear(authHeader)
		encrypted, err := nexuscrypto.EncryptProxmoxToken(key, id, server, authHeader)
		if err != nil {
			return ProxmoxProfileView{}, err
		}
		profile = proxmoxProfile{ID: id, ServerID: server, Node: input.Node, Cluster: input.Cluster, TLSName: input.TLSName, CAPEM: input.CAPEM, TokenEnc: encrypted, CreatedAt: time.Now().UTC()}
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !s.proxmoxAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		var current proxmoxProfile
		err := tx.First(&current, "server_id=?", server).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if current.ID != revision {
			return ErrProxmoxChanged
		}
		if input != nil {
			profile.GuestTopology = current.GuestTopology
			if input.GuestTopology != nil {
				profile.GuestTopology = *input.GuestTopology
			}
			profile.GuestSnapshots = current.GuestSnapshots
			if input.GuestSnapshots != nil {
				profile.GuestSnapshots = *input.GuestSnapshots
			}
		}
		if input != nil && input.KeepCA {
			if current.CAPEM == "" {
				return ErrProxmoxProfile
			}
			profile.CAPEM = current.CAPEM
		}
		if current.ID != "" {
			if err := tx.Delete(&current).Error; err != nil {
				return err
			}
		}
		if input != nil {
			if err := tx.Create(&profile).Error; err != nil {
				return err
			}
		}
		sources := append(slices.Clone(proxmoxSources[:]), proxmoxTopologySource, proxmoxSnapshotSource)
		for _, model := range []any{&Resource{}, &Relationship{}} {
			if err := tx.Model(model).Where("server_id=? AND source IN ? AND data_state='fresh'", server, sources).
				Update("data_state", "stale").Error; err != nil {
				return err
			}
		}
		return authorization.New(tx).Record(access.User.ID, "inventory.proxmox.configure", server, "updated", "", access.Session.ID)
	})
	return profile.view(), err
}

type ProxmoxResource struct {
	Node                string `json:"node"`
	ObjectType          string `json:"objectType"`
	Name                string `json:"name"`
	GuestID             int    `json:"guestId,omitempty"`
	GuestType           string `json:"guestType,omitempty"`
	Slot                string `json:"slot,omitempty"`
	Target              string `json:"target,omitempty"`
	VLAN                int    `json:"vlan,omitempty"`
	State               string `json:"state"`
	CPUs                int    `json:"cpus,omitempty"`
	MemoryBytes         int64  `json:"memoryBytes,omitempty"`
	CapacityBytes       int64  `json:"capacityBytes,omitempty"`
	UsedBytes           int64  `json:"usedBytes,omitempty"`
	Driver              string `json:"driver,omitempty"`
	Shared              bool   `json:"shared,omitempty"`
	SnapshotParent      string `json:"snapshotParent,omitempty"`
	SnapshotTime        int64  `json:"snapshotTime,omitempty"`
	SnapshotMemory      bool   `json:"snapshotMemory,omitempty"`
	SnapshotBase        bool   `json:"snapshotBase,omitempty"`
	GuestUID            string `gorm:"column:guest_uid" json:"guestUid,omitempty"`
	GuestRegistrationMS int64  `gorm:"column:guest_registration_ms" json:"guestRegistrationMs,omitempty"`
}

func validProxmoxRegistration(uid string, registered int64) bool {
	return proxmoxGuestUID.MatchString(uid) && registered > 0 && registered <= 999999999999999
}

func (resource *ProxmoxResource) readRegistration(uidRaw, timeRaw json.RawMessage) {
	var uid string
	var registered json.Number
	if json.Unmarshal(uidRaw, &uid) != nil || json.Unmarshal(timeRaw, &registered) != nil {
		return
	}
	if timestamp, err := registered.Int64(); err == nil && validProxmoxRegistration(uid, timestamp) {
		resource.GuestUID, resource.GuestRegistrationMS = uid, timestamp
	}
}

func (resource ProxmoxResource) source() string {
	switch resource.ObjectType {
	case "nic", "disk", "bridge":
		return proxmoxTopologySource
	default:
		return "proxmox-" + resource.ObjectType
	}
}
func (resource ProxmoxResource) key() string {
	if resource.ObjectType == "snapshot" {
		return fmt.Sprintf("%s %d %s", resource.GuestType, resource.GuestID, resource.Name)
	}
	if resource.Slot != "" {
		return fmt.Sprintf("%s %d %s", resource.GuestType, resource.GuestID, resource.Slot)
	}
	if resource.GuestID != 0 {
		return strconv.Itoa(resource.GuestID)
	}
	return resource.Node + " " + resource.Name
}
func (resource ProxmoxResource) label() string {
	if resource.Slot != "" {
		return fmt.Sprintf("%d · %s", resource.GuestID, resource.Slot)
	}
	if resource.GuestID != 0 {
		return fmt.Sprintf("%s (%d)", resource.Name, resource.GuestID)
	}
	return resource.Name
}

type proxmoxResourceRow struct {
	ResourceID string `gorm:"primaryKey"`
	ProxmoxResource
}

func (proxmoxResourceRow) TableName() string { return "inventory_proxmox_resources" }

type proxmoxObservation struct {
	Profile   string
	Topology  bool
	Snapshots bool
	Resources []ProxmoxResource
	Complete  map[string]bool
}

type proxmoxDial func(context.Context, string, string) (net.Conn, error)

func collectProxmox(ctx context.Context, profile proxmoxProfile, header []byte, dial proxmoxDial) proxmoxObservation {
	result := proxmoxObservation{Profile: profile.ID, Topology: profile.GuestTopology, Snapshots: profile.GuestSnapshots, Complete: map[string]bool{}}
	roots, err := proxmoxRoots(profile.CAPEM)
	parts := strings.SplitN(string(header), "=", 3)
	if err != nil || (!profile.Cluster && !proxmoxNode.MatchString(profile.Node)) || len(parts) != 3 ||
		parts[0] != "PVEAPIToken" || !proxmoxTokenID.MatchString(parts[1]) || !proxmoxSecret.MatchString(parts[2]) {
		return result
	}
	secret := strings.ToLower(parts[2])
	hasCredential := func(value string) bool {
		return strings.Contains(value, parts[1]) || strings.Contains(strings.ToLower(value), secret)
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: profile.TLSName},
			DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx, "tcp", "127.0.0.1:8006")
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	read := func(path, query string, out any) bool {
		target := url.URL{Scheme: "https", Host: net.JoinHostPort(profile.TLSName, "8006"), Path: "/api2/json/" + path, RawQuery: query}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return false
		}
		request.Header.Set("Authorization", string(header))
		response, err := client.Do(request)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, (512<<10)+1))
		if err != nil || len(data) > 512<<10 {
			return false
		}
		defer clear(data)
		// Reject any echoed token in data before formatting or persistence.
		if hasCredential(string(data)) {
			return false
		}
		var envelope struct{ Data json.RawMessage }
		defer func() { clear(envelope.Data) }()
		return json.Unmarshal(data, &envelope) == nil && len(envelope.Data) != 0 && string(envelope.Data) != "null" &&
			json.Unmarshal(envelope.Data, out) == nil
	}

	if profile.Cluster {
		readProxmoxCluster(&result, read, hasCredential)
	} else {
		readProxmoxNode(profile.Node, &result, read, hasCredential)
	}
	if profile.GuestTopology || profile.GuestSnapshots {
		readProxmoxGuestDetails(ctx, &result, read, hasCredential)
	}
	return result
}

func readProxmoxNode(nodeName string, result *proxmoxObservation, read func(string, string, any) bool, hasCredential func(string) bool) {
	readNode := func(name string, out any) bool {
		return read("nodes/"+nodeName+"/"+name, "", out)
	}
	var node struct {
		CPUInfo struct{ CPUs int }    `json:"cpuinfo"`
		Memory  struct{ Total int64 } `json:"memory"`
	}
	if readNode("status", &node) && node.CPUInfo.CPUs > 0 && node.CPUInfo.CPUs <= 65536 && node.Memory.Total > 0 {
		result.Resources = append(result.Resources, ProxmoxResource{Node: nodeName, Name: nodeName, ObjectType: "node", State: "online", CPUs: node.CPUInfo.CPUs, MemoryBytes: node.Memory.Total})
		result.Complete["proxmox-node"] = true
	}

	for _, kind := range []string{"qemu", "lxc"} {
		var rows []struct {
			ID         int             `json:"vmid"`
			Name       string          `json:"name"`
			State      string          `json:"status"`
			CPUs       int             `json:"cpus"`
			Memory     int64           `json:"maxmem"`
			Disk       int64           `json:"maxdisk"`
			Template   int             `json:"template"`
			UID        json.RawMessage `json:"uid"`
			Registered json.RawMessage `json:"rtime"`
		}
		if !readNode(kind, &rows) || rows == nil || len(rows) > maxProxmoxRows {
			continue
		}
		complete := true
		seen := map[int]bool{}
		for _, row := range rows {
			if row.ID < 100 || row.ID > 999999999 || seen[row.ID] || row.CPUs < 0 || row.CPUs > 65536 || row.Memory < 0 || row.Disk < 0 ||
				len(row.Name) > 256 || hasCredential(row.Name) ||
				!slices.Contains([]string{"running", "stopped", "paused", "unknown", "suspended"}, row.State) {
				complete = false
				continue
			}
			seen[row.ID] = true
			name := clean(row.Name)
			if name == "" {
				name = strings.ToUpper(kind) + " guest"
			}
			state := row.State
			if row.Template == 1 {
				state = "template"
			}
			resource := ProxmoxResource{Node: nodeName, ObjectType: kind, Name: name, GuestID: row.ID, State: state,
				CPUs: row.CPUs, MemoryBytes: row.Memory, CapacityBytes: row.Disk}
			resource.readRegistration(row.UID, row.Registered)
			result.Resources = append(result.Resources, resource)
		}
		result.Complete["proxmox-"+kind] = complete
	}

	var pools []struct {
		Name    string `json:"storage"`
		Driver  string `json:"type"`
		Total   int64  `json:"total"`
		Used    int64  `json:"used"`
		Active  int    `json:"active"`
		Enabled int    `json:"enabled"`
		Shared  int    `json:"shared"`
	}
	if readNode("storage", &pools) && pools != nil && len(pools) <= maxProxmoxRows {
		seen := map[string]bool{}
		complete := true
		for _, pool := range pools {
			if !proxmoxStorageID.MatchString(pool.Name) || !proxmoxNode.MatchString(pool.Driver) || seen[pool.Name] || pool.Total < 0 || pool.Used < 0 ||
				hasCredential(pool.Name) || hasCredential(pool.Driver) {
				complete = false
				continue
			}
			seen[pool.Name] = true
			state := "unavailable"
			if pool.Active == 1 {
				state = "active"
			}
			if pool.Enabled == 0 {
				state = "disabled"
			}
			result.Resources = append(result.Resources, ProxmoxResource{Node: nodeName, Name: pool.Name, ObjectType: "storage",
				State: state, CapacityBytes: pool.Total, UsedBytes: pool.Used, Shared: pool.Shared == 1, Driver: pool.Driver})
		}
		result.Complete["proxmox-storage"] = complete
	}
}
