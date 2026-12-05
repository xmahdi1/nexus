package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestJobOutputPurposeAndIdentityBinding(t *testing.T) {
	key := bytes.Repeat([]byte{4}, 32)
	value := []byte("protected output fixture")
	sealed, err := EncryptJobOutput(key, "run", "server", value)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecryptJobOutput(key, "run", "server", sealed)
	if err != nil || !bytes.Equal(decoded, value) {
		t.Fatal(err)
	}
	for _, test := range []struct {
		id, server string
		key        []byte
	}{{"other", "server", key}, {"run", "other", key}, {"run", "server", bytes.Repeat([]byte{5}, 32)}} {
		if _, err := DecryptJobOutput(test.key, test.id, test.server, sealed); err == nil {
			t.Fatal("binding or key accepted")
		}
	}
	if _, err := DecryptDeploymentVariables(key, "run", "server", sealed); err == nil {
		t.Fatal("job output accepted as deployment variables")
	}
	altered := sealed[:len(sealed)-4] + "AAAA"
	if _, err := DecryptJobOutput(key, "run", "server", altered); err == nil {
		t.Fatal("tampered output accepted")
	}
}

func TestCentralAnsibleOutputCannotBeSubstitutedForRemoteOutput(t *testing.T) {
	key := bytes.Repeat([]byte{4}, 32)
	sealed, err := EncryptCentralAnsibleOutput(key, "run", []byte("protected local receipt"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptJobOutput(key, "run", "", sealed)
	if err != nil || string(plain) != "protected local receipt" {
		t.Fatal("central receipt cannot be read", err)
	}
	for _, value := range []struct{ id, server string }{{"other", ""}, {"run", "server"}, {"", ""}, {"run\x00other", ""}} {
		if _, err := DecryptJobOutput(key, value.id, value.server, sealed); err == nil {
			t.Fatal("central output lost its identity or purpose", value)
		}
	}
	if _, err := DecryptJobOutput(bytes.Repeat([]byte{5}, 32), "run", "", sealed); err == nil {
		t.Fatal("central receipt accepted another key")
	}
	if _, err := Decrypt(key, sealed); err == nil {
		t.Fatal("central receipt lost its purpose binding")
	}
	remote, err := EncryptJobOutput(key, "run", "server", []byte("remote receipt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptJobOutput(key, "run", "", remote); err == nil {
		t.Fatal("remote receipt became central")
	}
	if _, err := EncryptJobOutput(key, "run", "", nil); err == nil {
		t.Fatal("remote encryption accepted a missing server")
	}
	for _, value := range []string{sealed[:len(sealed)-4] + "AAAA", strings.Replace(sealed, "central-ansible-v1:", "v1:", 1)} {
		if _, err := DecryptJobOutput(key, "run", "", value); err == nil {
			t.Fatal("tampered receipt accepted")
		}
	}
}
