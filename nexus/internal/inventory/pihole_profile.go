package inventory

import (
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

var ErrPiHoleProfile = errors.New("invalid Pi-hole settings")
var ErrPiHoleChanged = errors.New("Pi-hole settings changed")

type piholeProfile struct {
	ID            string
	ServerID      string
	Address       string
	Port          int
	TLSName       string `gorm:"column:tls_name"`
	CAPEM         string `gorm:"column:ca_pem"`
	CredentialEnc string
}

func (piholeProfile) TableName() string { return "pihole_inventory_profiles" }

func (profile piholeProfile) endpoint() string {
	return net.JoinHostPort(profile.Address, strconv.Itoa(profile.Port))
}

func (profile piholeProfile) applianceKey() string {
	return hash(profile.endpoint() + "\x00" + profile.TLSName)
}

type PiHoleProfileView struct {
	Configured bool   `json:"configured"`
	Revision   string `json:"revision"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	TLSName    string `json:"tlsName"`
	CustomCA   bool   `json:"customCa"`
}

type PiHoleSettings struct {
	Revision string `json:"revision"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	TLSName  string `json:"tlsName"`
	CAPEM    string `json:"caPem"`
	KeepCA   bool   `json:"keepCa"`
	Password string `json:"password"`
}

func (profile piholeProfile) view() PiHoleProfileView {
	return PiHoleProfileView{Configured: profile.ID != "", Revision: profile.ID, Address: profile.Address,
		Port: profile.Port, TLSName: profile.TLSName, CustomCA: profile.CAPEM != ""}
}

func validPiHolePassword(password string) bool {
	return len(password) >= 16 && len(password) <= 256 && utf8.ValidString(password) &&
		strings.IndexFunc(password, unicode.IsControl) < 0 && strings.TrimSpace(password) != ""
}

func (s *Service) PiHoleProfile(access *auth.Access, server string) (PiHoleProfileView, error) {
	var profile piholeProfile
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

func (s *Service) ChangePiHole(access *auth.Access, server string, input *PiHoleSettings, key []byte, revision string) (PiHoleProfileView, error) {
	if !s.applianceSettingsAllowed(s.DB, access, server) || len(key) != 32 {
		return PiHoleProfileView{}, authorization.ErrDenied
	}
	var profile piholeProfile
	if input != nil {
		ip, valid := validInventoryEndpoint(input.Address, input.Port, input.TLSName, input.CAPEM, input.KeepCA)
		tlsName := strings.ToLower(input.TLSName)
		if !valid || !validPiHolePassword(input.Password) || strings.Contains(tlsName, strings.ToLower(input.Password)) ||
			strings.Contains(ip.String(), strings.ToLower(input.Password)) {
			return PiHoleProfileView{}, ErrPiHoleProfile
		}
		id, err := audit.NewID()
		if err != nil {
			return PiHoleProfileView{}, err
		}
		plain := []byte(input.Password)
		defer clear(plain)
		sealed, err := crypto.EncryptPiHoleCredential(key, id, server, plain)
		if err != nil {
			return PiHoleProfileView{}, err
		}
		profile = piholeProfile{ID: id, ServerID: server, Address: ip.String(), Port: input.Port,
			TLSName: tlsName, CAPEM: input.CAPEM, CredentialEnc: sealed}
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		var current piholeProfile
		if err := tx.Take(&current, "server_id=?", server).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if current.ID != revision {
			return ErrPiHoleChanged
		}
		if input != nil && input.KeepCA {
			if current.CAPEM == "" {
				return ErrPiHoleProfile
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
		for _, model := range []any{&Resource{}, &Relationship{}} {
			if err := tx.Model(model).Where("server_id=? AND source IN ? AND data_state='fresh'", server, piholeSources[:]).
				Update("data_state", "stale").Error; err != nil {
				return err
			}
		}
		return authorization.New(tx).Record(access.User.ID, "inventory.pihole.configure", server, "updated", "", access.Session.ID)
	})
	return profile.view(), err
}
