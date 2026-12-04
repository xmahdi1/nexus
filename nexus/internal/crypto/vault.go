package crypto

import (
	"encoding/hex"
	"errors"
	"strings"
)

func vaultRecoveryBinding(installation, operation string) ([]byte, error) {
	if len(installation) != 32 || len(operation) != 32 {
		return nil, errors.New("invalid Vault recovery context")
	}
	identity, err := hex.DecodeString(installation + operation)
	if err != nil {
		return nil, errors.New("invalid Vault recovery context")
	}
	return append([]byte("nexus:vault-custody:v1\x00"), identity...), nil
}

func EncryptVaultRecoveryKey(key []byte, installation, operation string, private []byte) (string, error) {
	binding, err := vaultRecoveryBinding(installation, operation)
	if err != nil || len(key) != 32 || len(private) != 32 {
		return "", errors.New("invalid Vault recovery key")
	}
	sealed, err := EncryptBound(key, private, binding)
	if err != nil {
		return "", err
	}
	return "v1:" + sealed, nil
}

func DecryptVaultRecoveryKey(key []byte, installation, operation, value string) ([]byte, error) {
	binding, err := vaultRecoveryBinding(installation, operation)
	payload, present := strings.CutPrefix(value, "v1:")
	if err != nil || len(key) != 32 || !present {
		return nil, errors.New("invalid Vault recovery context")
	}
	private, err := DecryptBound(key, payload, binding)
	if err != nil || len(private) != 32 {
		clear(private)
		return nil, errors.New("invalid Vault recovery key")
	}
	return private, nil
}
