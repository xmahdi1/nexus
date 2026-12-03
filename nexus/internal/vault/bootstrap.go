package vault

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const recoveryShares = 3
const recoveryThreshold = 2
const recoveryLimit = 12 * 1024

var ErrBootstrapUncertain = errors.New("Vault initialization could not be confirmed")

type BootstrapIdentity struct {
	Installation string
	Operation    string
}

func (id BootstrapIdentity) recoveryContext() ([]byte, error) {
	if len(id.Installation) != 32 || len(id.Operation) != 32 {
		return nil, errors.New("invalid Vault bootstrap identity")
	}
	raw, err := hex.DecodeString(id.Installation + id.Operation)
	if err != nil {
		return nil, errors.New("invalid Vault bootstrap identity")
	}
	return append([]byte("nexus:vault-recovery:v1\x00"), raw...), nil
}

type RecoveryKit struct {
	Shares    []string `json:"keys_base64"`
	RootToken string   `json:"root_token"`
}

func readRecoveryKit(data []byte) (RecoveryKit, error) {
	var kit RecoveryKit
	if json.Unmarshal(data, &kit) != nil || len(kit.Shares) != recoveryShares || len(kit.RootToken) == 0 ||
		len(kit.RootToken) > 8192 || strings.ContainsAny(kit.RootToken, "\r\n\x00") {
		return RecoveryKit{}, errors.New("invalid Vault recovery material")
	}
	seen := map[string]bool{}
	for _, share := range kit.Shares {
		if !validRecoveryShare(share) || seen[share] {
			return RecoveryKit{}, errors.New("invalid Vault recovery shares")
		}
		seen[share] = true
	}
	return kit, nil
}

func validRecoveryShare(share string) bool {
	if len(share) > 172 || strings.ContainsAny(share, "\r\n") {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(share)
	defer clear(key)
	return err == nil && len(key) >= 16 && len(key) <= 128
}

// UnsealManaged restores access using owner-held shares. Every request stays on
// the same verified installation connection. It never keeps or logs the shares.
func UnsealManaged(ctx context.Context, client *http.Client, p Profile, shares [2]string) error {
	if client == nil || p.Validate() != nil || p.Namespace != "" || shares[0] == shares[1] ||
		!validRecoveryShare(shares[0]) || !validRecoveryShare(shares[1]) {
		return errors.New("two distinct Vault recovery shares are required")
	}
	managed := *client
	managed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	health, err := Inspect(ctx, &managed, p, "")
	if err != nil || !health.Health.Initialized {
		return errors.New("initialized Vault is unavailable")
	}
	if !health.Health.Sealed {
		return nil
	}
	for _, share := range shares {
		sealed, err := submitShare(ctx, &managed, p, share)
		if err != nil {
			return err
		}
		if !sealed {
			return nil
		}
	}
	return errors.New("Vault remains sealed")
}

func submitShare(ctx context.Context, client *http.Client, profile Profile, share string) (bool, error) {
	body, _ := json.Marshal(map[string]string{"key": share})
	defer clear(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+profile.TLSName+"/v1/sys/unseal", bytes.NewReader(body))
	if err != nil {
		return true, errors.New("invalid Vault unseal request")
	}
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return true, errors.New("Vault unseal outcome is unconfirmed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return true, errors.New("Vault did not accept the recovery share")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, recoveryLimit+1))
	defer clear(data)
	var result struct{ Sealed *bool }
	if err != nil || len(data) > recoveryLimit || json.Unmarshal(data, &result) != nil || result.Sealed == nil {
		return true, errors.New("Vault unseal outcome is unconfirmed")
	}
	return *result.Sealed, nil
}

// InitializeManaged asks Vault to initialize exactly once. The caller must
// durably reserve this identity and recipient in reserve before dispatch.
// save receives only ciphertext and must journal it independently of the
// request lifetime. A lost result requires recovery, never a repeated init.
func InitializeManaged(ctx context.Context, client *http.Client, p Profile, id BootstrapIdentity, recipient *ecdh.PublicKey, reserve func() error, save func([]byte) error) error {
	info, err := id.recoveryContext()
	if err != nil || client == nil || p.Validate() != nil || p.Namespace != "" ||
		recipient == nil || recipient.Curve() != ecdh.X25519() || reserve == nil || save == nil {
		return errors.New("invalid Vault bootstrap configuration")
	}
	publicKey, err := hpke.NewDHKEMPublicKey(recipient)
	if err != nil {
		return errors.New("invalid Vault recovery recipient")
	}
	encapsulation, sender, err := hpke.NewSender(publicKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return errors.New("invalid Vault recovery recipient")
	}
	bootstrap := *client
	bootstrap.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	health, err := Inspect(ctx, &bootstrap, p, "")
	if err != nil || health.Health.Status != http.StatusNotImplemented || health.Health.Initialized {
		return errors.New("Vault must be online and uninitialized")
	}
	body, _ := json.Marshal(map[string]int{"secret_shares": recoveryShares, "secret_threshold": recoveryThreshold})
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+p.TLSName+"/v1/sys/init", bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Vault bootstrap request")
	}
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/json")
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := reserve(); err != nil {
		return errors.New("could not reserve Vault initialization")
	}
	response, err := bootstrap.Do(request)
	if err != nil {
		return ErrBootstrapUncertain
	}
	defer response.Body.Close()
	result, err := io.ReadAll(io.LimitReader(response.Body, recoveryLimit+1))
	defer clear(result)
	if err != nil || len(result) > recoveryLimit || response.StatusCode != http.StatusOK {
		return ErrBootstrapUncertain
	}
	kit, err := readRecoveryKit(result)
	if err != nil {
		return ErrBootstrapUncertain
	}
	private, _ := json.Marshal(kit)
	defer clear(private)
	encrypted, err := sender.Seal(nil, private)
	if err != nil || save(append(encapsulation, encrypted...)) != nil {
		return ErrBootstrapUncertain
	}
	return nil
}

// OpenRecoveryKit is for the recovery custodian. Bootstrap helpers never
// receive the private key and cannot recover the stored envelope themselves.
func OpenRecoveryKit(id BootstrapIdentity, key *ecdh.PrivateKey, encrypted []byte) (RecoveryKit, error) {
	info, err := id.recoveryContext()
	if err != nil || key == nil || key.Curve() != ecdh.X25519() || len(encrypted) <= 32 || len(encrypted) > recoveryLimit+48 {
		return RecoveryKit{}, errors.New("invalid Vault recovery envelope")
	}
	privateKey, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		return RecoveryKit{}, errors.New("invalid Vault recovery key")
	}
	private, err := hpke.Open(privateKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info, encrypted)
	if err != nil {
		return RecoveryKit{}, errors.New("cannot open Vault recovery envelope")
	}
	defer clear(private)
	return readRecoveryKit(private)
}
