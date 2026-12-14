package inventory

import (
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/crypto"
	"gorm.io/gorm"
)

var (
	ErrOPNsenseProfile = errors.New("invalid OPNsense settings")
	ErrOPNsenseChanged = errors.New("OPNsense settings changed")
	opnsenseCredential = regexp.MustCompile(`^[A-Za-z0-9._+/=-]{16,256}$`)
)

type opnsenseProfile struct {
	ID            string
	ServerID      string
	Address       string
	Port          int
	TLSName       string `gorm:"column:tls_name"`
	CAPEM         string `gorm:"column:ca_pem"`
	CredentialEnc string
	UnboundDNS    bool
	KeaIPv4       bool `gorm:"column:kea_ipv4"`
	KeaIPv6       bool `gorm:"column:kea_ipv6"`
	FirewallRules bool
	DnsmasqDHCP   bool `gorm:"column:dnsmasq_dhcp"`
}

func (opnsenseProfile) TableName() string { return "opnsense_inventory_profiles" }

func (profile opnsenseProfile) endpoint() string {
	return net.JoinHostPort(profile.Address, strconv.Itoa(profile.Port))
}

func (profile opnsenseProfile) applianceKey() string {
	return hash(profile.endpoint() + "\x00" + profile.TLSName)
}

type OPNsenseProfileView struct {
	Configured    bool   `json:"configured"`
	Revision      string `json:"revision"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	TLSName       string `json:"tlsName"`
	CustomCA      bool   `json:"customCa"`
	UnboundDNS    bool   `json:"unboundDns"`
	KeaIPv4       bool   `json:"keaIpv4"`
	KeaIPv6       bool   `json:"keaIpv6"`
	FirewallRules bool   `json:"firewallRules"`
	DnsmasqDHCP   bool   `json:"dnsmasqDhcp"`
}

type OPNsenseSettings struct {
	Revision      string `json:"revision"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	TLSName       string `json:"tlsName"`
	CAPEM         string `json:"caPem"`
	KeepCA        bool   `json:"keepCa"`
	APIKey        string `json:"apiKey"`
	APISecret     string `json:"apiSecret"`
	UnboundDNS    bool   `json:"unboundDns"`
	KeaIPv4       *bool  `json:"keaIpv4"`
	KeaIPv6       *bool  `json:"keaIpv6"`
	FirewallRules *bool  `json:"firewallRules"`
	DnsmasqDHCP   *bool  `json:"dnsmasqDhcp"`
}

func (profile opnsenseProfile) view() OPNsenseProfileView {
	return OPNsenseProfileView{Configured: profile.ID != "", Revision: profile.ID, Address: profile.Address,
		Port: profile.Port, TLSName: profile.TLSName, CustomCA: profile.CAPEM != "", UnboundDNS: profile.UnboundDNS,
		KeaIPv4: profile.KeaIPv4, KeaIPv6: profile.KeaIPv6, FirewallRules: profile.FirewallRules, DnsmasqDHCP: profile.DnsmasqDHCP}
}

func (s *Service) OPNsenseProfile(access *auth.Access, server string) (OPNsenseProfileView, error) {
	var profile opnsenseProfile
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		err := tx.Take(&profile, "server_id=?", server).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	})
	return profile.view(), err
}

func (s *Service) ChangeOPNsense(access *auth.Access, server string, input *OPNsenseSettings, key []byte, revision string) (OPNsenseProfileView, error) {
	if !s.applianceSettingsAllowed(s.DB, access, server) || len(key) != 32 {
		return OPNsenseProfileView{}, authorization.ErrDenied
	}
	var profile opnsenseProfile
	if input != nil {
		ip, valid := validInventoryEndpoint(input.Address, input.Port, input.TLSName, input.CAPEM, input.KeepCA)
		if !valid || !opnsenseCredential.MatchString(input.APIKey) || !opnsenseCredential.MatchString(input.APISecret) ||
			strings.Contains(input.TLSName, input.APIKey) || strings.Contains(input.TLSName, input.APISecret) {
			return OPNsenseProfileView{}, ErrOPNsenseProfile
		}
		id, err := audit.NewID()
		if err != nil {
			return OPNsenseProfileView{}, err
		}
		plain := []byte(input.APIKey + ":" + input.APISecret)
		defer clear(plain)
		sealed, err := crypto.EncryptOPNsenseCredential(key, id, server, plain)
		if err != nil {
			return OPNsenseProfileView{}, err
		}
		profile = opnsenseProfile{ID: id, ServerID: server, Address: ip.Unmap().String(), Port: input.Port,
			TLSName: strings.ToLower(input.TLSName), CAPEM: input.CAPEM, CredentialEnc: sealed, UnboundDNS: input.UnboundDNS}
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		var current opnsenseProfile
		if err := tx.Take(&current, "server_id=?", server).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if current.ID != revision {
			return ErrOPNsenseChanged
		}
		if input != nil && input.KeepCA {
			if current.CAPEM == "" {
				return ErrOPNsenseProfile
			}
			profile.CAPEM = current.CAPEM
		}
		if current.ID != "" {
			if err := tx.Delete(&current).Error; err != nil {
				return err
			}
		}
		if input != nil {
			profile.KeaIPv4, profile.KeaIPv6 = current.KeaIPv4, current.KeaIPv6
			profile.FirewallRules = current.FirewallRules
			profile.DnsmasqDHCP = current.DnsmasqDHCP
			if input.KeaIPv4 != nil {
				profile.KeaIPv4 = *input.KeaIPv4
			}
			if input.KeaIPv6 != nil {
				profile.KeaIPv6 = *input.KeaIPv6
			}
			if input.FirewallRules != nil {
				profile.FirewallRules = *input.FirewallRules
			}
			if input.DnsmasqDHCP != nil {
				profile.DnsmasqDHCP = *input.DnsmasqDHCP
			}
			if err := tx.Create(&profile).Error; err != nil {
				return err
			}
		}
		for _, model := range []any{&Resource{}, &Relationship{}} {
			if err := tx.Model(model).Where("server_id=? AND source IN ? AND data_state='fresh'", server, opnsenseSources[:]).
				Update("data_state", "stale").Error; err != nil {
				return err
			}
		}
		return authorization.New(tx).Record(access.User.ID, "inventory.opnsense.configure", server, "updated", "", access.Session.ID)
	})
	return profile.view(), err
}
