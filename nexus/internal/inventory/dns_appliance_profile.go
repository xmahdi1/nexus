package inventory

import (
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/crypto"
	"gorm.io/gorm"
)

var ErrDNSApplianceProfile = errors.New("invalid DNS appliance settings")
var ErrDNSApplianceChanged = errors.New("DNS appliance settings changed")

type dnsApplianceProfile struct {
	ID            string
	ServerID      string
	Address       string
	Port          int
	TLSName       string `gorm:"column:tls_name"`
	CAPEM         string `gorm:"column:ca_pem"`
	CredentialEnc string
	ZonesJSON     string `gorm:"column:zones_json;->"`
}

func (profile dnsApplianceProfile) endpoint() string {
	return net.JoinHostPort(profile.Address, strconv.Itoa(profile.Port))
}

func (profile dnsApplianceProfile) applianceKey() string {
	return hash(profile.endpoint() + "\x00" + profile.TLSName)
}

type DNSApplianceProfileView struct {
	Configured bool     `json:"configured"`
	Revision   string   `json:"revision"`
	Address    string   `json:"address"`
	Port       int      `json:"port"`
	TLSName    string   `json:"tlsName"`
	CustomCA   bool     `json:"customCa"`
	Zones      []string `json:"zones,omitempty"`
}

type DNSApplianceSettings struct {
	Revision string   `json:"revision"`
	Address  string   `json:"address"`
	Port     int      `json:"port"`
	TLSName  string   `json:"tlsName"`
	CAPEM    string   `json:"caPem"`
	KeepCA   bool     `json:"keepCa"`
	Password string   `json:"password"`
	Username string   `json:"username"`
	Zones    []string `json:"zones"`
}

func (profile dnsApplianceProfile) view() DNSApplianceProfileView {
	return DNSApplianceProfileView{Configured: profile.ID != "", Revision: profile.ID, Address: profile.Address,
		Port: profile.Port, TLSName: profile.TLSName, CustomCA: profile.CAPEM != "", Zones: profile.selectedZones()}
}

func (profile dnsApplianceProfile) selectedZones() []string {
	var zones []string
	if profile.ZonesJSON == "" || json.Unmarshal([]byte(profile.ZonesJSON), &zones) != nil {
		return nil
	}
	zones, _ = normalizePowerDNSZones(zones)
	return zones
}

func validPiHolePassword(password string) bool {
	return len(password) >= 16 && len(password) <= 256 && utf8.ValidString(password) &&
		strings.IndexFunc(password, unicode.IsControl) < 0 && strings.TrimSpace(password) != ""
}

func (s *Service) DNSApplianceProfile(access *auth.Access, server string, source DNSAppliance) (DNSApplianceProfileView, error) {
	var profile dnsApplianceProfile
	settings := source.settings()
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if settings.table == "" || !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		err := tx.Table(settings.table).Take(&profile, "server_id=?", server).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	})
	return profile.view(), err
}

func (s *Service) ChangeDNSAppliance(access *auth.Access, server string, source DNSAppliance, input *DNSApplianceSettings, key []byte, revision string) (DNSApplianceProfileView, error) {
	settings := source.settings()
	if settings.table == "" || !s.applianceSettingsAllowed(s.DB, access, server) || len(key) != 32 {
		return DNSApplianceProfileView{}, authorization.ErrDenied
	}
	var profile dnsApplianceProfile
	var zonesJSON []byte
	if input != nil {
		ip, valid := validInventoryEndpoint(input.Address, input.Port, input.TLSName, input.CAPEM, input.KeepCA)
		tlsName := strings.ToLower(input.TLSName)
		credential, accepted := source.credential(input.Username, input.Password)
		defer clear(credential)
		password := strings.ToLower(input.Password)
		exposesPassword := func(text string) bool {
			return text == password || (len(password) >= 8 && strings.Contains(text, password))
		}
		if !valid || !accepted || exposesPassword(tlsName) || exposesPassword(ip.String()) {
			return DNSApplianceProfileView{}, ErrDNSApplianceProfile
		}
		if source == PowerDNSAuthoritative {
			zones, valid := normalizePowerDNSZones(input.Zones)
			if !valid {
				return DNSApplianceProfileView{}, ErrDNSApplianceProfile
			}
			for _, zone := range zones {
				if exposesPassword(zone) {
					return DNSApplianceProfileView{}, ErrDNSApplianceProfile
				}
			}
			var err error
			zonesJSON, err = json.Marshal(zones)
			if err != nil {
				return DNSApplianceProfileView{}, err
			}
		} else if len(input.Zones) != 0 {
			return DNSApplianceProfileView{}, ErrDNSApplianceProfile
		}
		id, err := audit.NewID()
		if err != nil {
			return DNSApplianceProfileView{}, err
		}
		sealed, err := settings.encrypt(key, id, server, credential)
		if err != nil {
			return DNSApplianceProfileView{}, err
		}
		profile = dnsApplianceProfile{ID: id, ServerID: server, Address: ip.String(), Port: input.Port,
			TLSName: tlsName, CAPEM: input.CAPEM, CredentialEnc: sealed}
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		var current dnsApplianceProfile
		if err := tx.Table(settings.table).Take(&current, "server_id=?", server).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if current.ID != revision {
			return ErrDNSApplianceChanged
		}
		if input != nil && input.KeepCA {
			if current.CAPEM == "" {
				return ErrDNSApplianceProfile
			}
			profile.CAPEM = current.CAPEM
		}
		if current.ID != "" {
			if err := tx.Table(settings.table).Delete(&current).Error; err != nil {
				return err
			}
		}
		if input != nil {
			if err := tx.Table(settings.table).Create(&profile).Error; err != nil {
				return err
			}
			if source == PowerDNSAuthoritative {
				profile.ZonesJSON = string(zonesJSON)
				if err := tx.Exec("UPDATE powerdns_inventory_profiles SET zones_json=? WHERE id=?", profile.ZonesJSON, profile.ID).Error; err != nil {
					return err
				}
			}
		}
		for _, model := range []any{&Resource{}, &Relationship{}} {
			if err := tx.Model(model).Where("server_id=? AND source IN ? AND data_state='fresh'", server, settings.sources).
				Update("data_state", "stale").Error; err != nil {
				return err
			}
		}
		return authorization.New(tx).Record(access.User.ID, settings.auditAction, server, "updated", "", access.Session.ID)
	})
	return profile.view(), err
}

// DNSAppliance selects a fixed credential binding and inventory scope.
type DNSAppliance uint8

const (
	PiHoleDNS DNSAppliance = iota + 1
	AdGuardDNS
	PowerDNSAuthoritative
	piholeProfileTable   = "pihole_inventory_profiles"
	adguardProfileTable  = "adguard_inventory_profiles"
	powerDNSProfileTable = "powerdns_inventory_profiles"
)

type dnsApplianceSettings struct {
	table, auditAction string
	sources            []string
	encrypt            func([]byte, string, string, []byte) (string, error)
}

func (source DNSAppliance) settings() dnsApplianceSettings {
	switch source {
	case PiHoleDNS:
		return dnsApplianceSettings{piholeProfileTable, "inventory.pihole.configure", piholeSources[:], crypto.EncryptPiHoleCredential}
	case AdGuardDNS:
		return dnsApplianceSettings{adguardProfileTable, "inventory.adguard.configure", adguardSources[:], crypto.EncryptAdGuardCredential}
	case PowerDNSAuthoritative:
		return dnsApplianceSettings{powerDNSProfileTable, "inventory.powerdns.configure", powerDNSSources[:], crypto.EncryptPowerDNSCredential}
	default:
		return dnsApplianceSettings{}
	}
}

func (source DNSAppliance) credential(username, password string) ([]byte, bool) {
	switch source {
	case PiHoleDNS:
		return []byte(password), username == "" && validPiHolePassword(password)
	case AdGuardDNS:
		return []byte(username + ":" + password), validAdGuardLogin(username, password)
	case PowerDNSAuthoritative:
		return []byte(password), username == "" && validPowerDNSKey(password)
	default:
		return nil, false
	}
}

func validAdGuardLogin(username, password string) bool {
	return len(username) <= 128 && len(password) <= 256 && strings.TrimSpace(username) != "" &&
		strings.TrimSpace(password) != "" && !strings.Contains(username, ":") &&
		utf8.ValidString(username) && utf8.ValidString(password) &&
		strings.IndexFunc(username, unicode.IsControl) < 0 && strings.IndexFunc(password, unicode.IsControl) < 0
}
