package crypto

import (
	"encoding/hex"
	"errors"
	"strings"
)

func vaultWorkloadBinding(id, server string) ([]byte, error) {
	if len(id) != 32 || len(server) == 0 || len(server) > 128 || strings.ContainsRune(server, '\x00') {
		return nil, errors.New("invalid Vault workload context")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return nil, errors.New("invalid Vault workload context")
	}
	return []byte("nexus:vault-workload:v1\x00" + id + "\x00" + server), nil
}

func EncryptVaultWorkload(key []byte, id, server string, identity []byte) (string, error) {
	binding, err := vaultWorkloadBinding(id, server)
	if err != nil || len(key) != 32 || len(identity) == 0 || len(identity) > 16384 {
		return "", errors.New("invalid Vault workload identity")
	}
	value, err := EncryptBound(key, identity, binding)
	if err != nil {
		return "", err
	}
	return "v1:" + value, nil
}

func DecryptVaultWorkload(key []byte, id, server, value string) ([]byte, error) {
	binding, err := vaultWorkloadBinding(id, server)
	encoded, versioned := strings.CutPrefix(value, "v1:")
	if err != nil || !versioned || len(key) != 32 || len(encoded) > 22000 {
		return nil, errors.New("invalid Vault workload identity")
	}
	identity, err := DecryptBound(key, encoded, binding)
	if err != nil || len(identity) == 0 || len(identity) > 16384 {
		clear(identity)
		return nil, errors.New("invalid Vault workload identity")
	}
	return identity, nil
}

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
