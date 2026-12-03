package vault

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestVaultBootstrapReservesBeforeInitAndSealsRecoveryMaterial(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := BootstrapIdentity{Installation: strings.Repeat("a", 32), Operation: strings.Repeat("b", 32)}
	const fixtureToken = "disposable-root-material"
	kit := RecoveryKit{RootToken: fixtureToken}
	for i := range recoveryShares {
		kit.Shares = append(kit.Shares, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 32)))
	}
	recovery, _ := json.Marshal(kit)
	for _, scenario := range []string{"success", "reservation failed", "reply lost", "journal failed"} {
		t.Run(scenario, func(t *testing.T) {
			reserved, applied := false, false
			requests := 0
			c := &http.Client{Transport: adminTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/sys/health" {
					code, data := 501, `{"initialized":false,"sealed":true,"standby":false}`
					if applied {
						code, data = 503, `{"initialized":true,"sealed":true,"standby":false}`
					}
					return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(data))}, nil
				}
				var fields map[string]int
				if r.URL.Path != "/v1/sys/init" || r.Method != http.MethodPut || r.GetBody != nil ||
					r.Header.Get("X-Vault-Token") != "" || !reserved || json.NewDecoder(r.Body).Decode(&fields) != nil ||
					fields["secret_shares"] != recoveryShares || fields["secret_threshold"] != recoveryThreshold {
					t.Fatal("invalid Vault initialization request")
				}
				requests++
				applied = true
				if scenario == "reply lost" {
					return nil, errors.New("fixture response lost")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(recovery))}, nil
			})}
			var envelope []byte
			reserve := func() error {
				if scenario == "reservation failed" {
					return errors.New("fixture reservation failed")
				}
				reserved = true
				return nil
			}
			save := func(ciphertext []byte) error {
				if scenario == "journal failed" {
					return errors.New("fixture journal failed")
				}
				envelope = ciphertext
				return nil
			}
			p := Profile{Port: 8200, TLSName: "vault.fixture"}
			err := InitializeManaged(t.Context(), c, p, id, key.PublicKey(), reserve, save)
			switch scenario {
			case "reservation failed":
				if err == nil || requests != 0 {
					t.Fatal("Vault initialized without a durable reservation")
				}
			case "reply lost", "journal failed":
				if !errors.Is(err, ErrBootstrapUncertain) || requests != 1 {
					t.Fatal("lost recovery result hid uncertainty", err)
				}
				if err := InitializeManaged(t.Context(), c, p, id, key.PublicKey(), reserve, save); err == nil || requests != 1 {
					t.Fatal("Vault initialization was repeated")
				}
			default:
				if err != nil || requests != 1 || bytes.Contains(envelope, []byte(fixtureToken)) {
					t.Fatal("initialization or private recovery delivery failed", err)
				}
				opened, err := OpenRecoveryKit(id, key, envelope)
				if err != nil || opened.RootToken != fixtureToken || len(opened.Shares) != recoveryShares {
					t.Fatal("owner could not recover the fixture Vault", err)
				}
				foreign := id
				foreign.Operation = strings.Repeat("c", 32)
				if _, err := OpenRecoveryKit(foreign, key, envelope); err == nil {
					t.Fatal("a different setup operation could open recovery material")
				}
			}
		})
	}
}
