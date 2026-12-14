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

type TailnetProvider string

const (
	Tailscale TailnetProvider = "tailscale"
	Headscale TailnetProvider = "headscale"
)

var (
	ErrTailnetSettings = errors.New("invalid tailnet settings")
	ErrTailnetChanged  = errors.New("tailnet settings changed")
	tailnetName        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,252}$`)
	tailnetClientID    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	tailnetCredential  = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)
)

func validTailnetCredential(value string) bool {
	return len(value) >= 16 && len(value) <= 1024 && tailnetCredential.MatchString(value)
}

func (p TailnetProvider) valid() bool    { return p == Tailscale || p == Headscale }
func (p TailnetProvider) source() string { return string(p) + "-devices" }

type tailnetProfile struct {
	ID            string
	ServerID      string
	Provider      TailnetProvider
	Address       string
	Port          int
	TLSName       string `gorm:"column:tls_name"`
	CAPEM         string `gorm:"column:ca_pem"`
	Tailnet       string
	ClientID      string
	CredentialEnc string
}

func (tailnetProfile) TableName() string { return "tailnet_inventory_profiles" }

func (p tailnetProfile) endpoint() string {
	return net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
}

func (p tailnetProfile) binding() string { return p.ServerID + ":" + string(p.Provider) }

func (p tailnetProfile) networkKey() string {
	return hash(strings.Join([]string{string(p.Provider), p.endpoint(), p.TLSName, p.Tailnet}, "\x00"))
}

type TailnetProfileView struct {
	Configured bool   `json:"configured"`
	Revision   string `json:"revision"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	TLSName    string `json:"tlsName"`
	CustomCA   bool   `json:"customCa"`
	Tailnet    string `json:"tailnet"`
	ClientID   string `json:"clientId"`
}

type TailnetSettings struct {
	Revision   string `json:"revision"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	TLSName    string `json:"tlsName"`
	CAPEM      string `json:"caPem"`
	KeepCA     bool   `json:"keepCa"`
	Tailnet    string `json:"tailnet"`
	ClientID   string `json:"clientId"`
	Credential string `json:"credential"`
}

func (p tailnetProfile) view() TailnetProfileView {
	return TailnetProfileView{Configured: p.ID != "", Revision: p.ID, Address: p.Address,
		Port: p.Port, TLSName: p.TLSName, CustomCA: p.CAPEM != "", Tailnet: p.Tailnet, ClientID: p.ClientID}
}

func tailnetProfileInput(server string, provider TailnetProvider, input TailnetSettings) (tailnetProfile, bool) {
	p := tailnetProfile{ServerID: server, Provider: provider}
	if !validTailnetCredential(input.Credential) {
		return p, false
	}
	switch provider {
	case Tailscale:
		if !tailnetName.MatchString(input.Tailnet) || !tailnetClientID.MatchString(input.ClientID) ||
			input.Address != "" || input.Port != 0 || input.TLSName != "" || input.CAPEM != "" || input.KeepCA {
			return p, false
		}
		p.Address, p.Port, p.TLSName = "api.tailscale.com", 443, "api.tailscale.com"
		p.Tailnet, p.ClientID = input.Tailnet, input.ClientID
	case Headscale:
		address, valid := validInventoryEndpoint(input.Address, input.Port, input.TLSName, input.CAPEM, input.KeepCA)
		if !valid || input.Tailnet != "" || input.ClientID != "" {
			return p, false
		}
		p.Address, p.Port, p.TLSName, p.CAPEM = address.String(), input.Port, strings.ToLower(input.TLSName), input.CAPEM
	default:
		return p, false
	}
	for _, field := range []string{p.TLSName, p.Tailnet, p.ClientID} {
		if strings.Contains(strings.ToLower(field), strings.ToLower(input.Credential)) {
			return p, false
		}
	}
	return p, true
}

func (s *Service) TailnetProfile(access *auth.Access, server string, provider TailnetProvider) (TailnetProfileView, error) {
	var profile tailnetProfile
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !provider.valid() || !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		err := tx.Take(&profile, "server_id=? AND provider=?", server, provider).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	})
	return profile.view(), err
}

func (s *Service) ChangeTailnet(access *auth.Access, server string, provider TailnetProvider, input *TailnetSettings, key []byte, revision string) (TailnetProfileView, error) {
	if !provider.valid() || !s.applianceSettingsAllowed(s.DB, access, server) || len(key) != 32 {
		return TailnetProfileView{}, authorization.ErrDenied
	}
	var replacement tailnetProfile
	if input != nil {
		profile, valid := tailnetProfileInput(server, provider, *input)
		if !valid {
			return TailnetProfileView{}, ErrTailnetSettings
		}
		var err error
		profile.ID, err = audit.NewID()
		if err != nil {
			return TailnetProfileView{}, err
		}
		credential := []byte(input.Credential)
		defer clear(credential)
		profile.CredentialEnc, err = crypto.EncryptTailnetCredential(key, profile.ID, profile.binding(), credential)
		if err != nil {
			return TailnetProfileView{}, err
		}
		replacement = profile
	}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if !s.applianceSettingsAllowed(tx, access, server) {
			return authorization.ErrDenied
		}
		var current tailnetProfile
		if err := tx.Take(&current, "server_id=? AND provider=?", server, provider).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if revision != current.ID {
			return ErrTailnetChanged
		}
		if input != nil && input.KeepCA {
			if current.CAPEM == "" {
				return ErrTailnetSettings
			}
			replacement.CAPEM = current.CAPEM
		}
		if current.ID != "" {
			if err := tx.Delete(&current).Error; err != nil {
				return err
			}
		}
		if input != nil {
			if err := tx.Create(&replacement).Error; err != nil {
				return err
			}
		}
		for _, model := range []any{&Resource{}, &Relationship{}} {
			if err := tx.Model(model).Where("server_id=? AND source=? AND data_state='fresh'", server, provider.source()).Update("data_state", "stale").Error; err != nil {
				return err
			}
		}
		return authorization.New(tx).Record(access.User.ID, "inventory."+string(provider)+".configure", server, "updated", "", access.Session.ID)
	})
	return replacement.view(), err
}
