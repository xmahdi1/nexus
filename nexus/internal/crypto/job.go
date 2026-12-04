package crypto

import (
	"errors"
	"strings"
)

const centralAnsibleOutput = "central-ansible-v1:"

// EncryptCentralAnsibleOutput binds a local worker receipt to its run and
// purpose without inventing a registered server or weakening remote bindings.
func EncryptCentralAnsibleOutput(key []byte, id string, plaintext []byte) (string, error) {
	if len(key) != 32 || id == "" || strings.ContainsRune(id, 0) {
		return "", errors.New("invalid central Ansible output context")
	}
	sealed, err := EncryptBound(key, plaintext, []byte("nexus:central-ansible-output:v1\x00"+id))
	if err != nil {
		return "", err
	}
	return centralAnsibleOutput + sealed, nil
}

func EncryptJobOutput(key []byte, id, server string, plaintext []byte) (string, error) {
	if len(key) != 32 || id == "" || server == "" || strings.ContainsAny(id+server, "\x00") {
		return "", errors.New("invalid job output context")
	}
	sealed, err := EncryptBound(key, plaintext, []byte("nexus:job-output:v1\x00"+id+"\x00"+server))
	if err != nil {
		return "", err
	}
	return "v1:" + sealed, nil
}
func DecryptJobOutput(key []byte, id, server, value string) ([]byte, error) {
	if len(key) == 32 && id != "" && !strings.ContainsRune(id, 0) && server == "" && strings.HasPrefix(value, centralAnsibleOutput) {
		return DecryptBound(key, strings.TrimPrefix(value, centralAnsibleOutput), []byte("nexus:central-ansible-output:v1\x00"+id))
	}
	if len(key) != 32 || id == "" || server == "" || strings.ContainsAny(id+server, "\x00") || !strings.HasPrefix(value, "v1:") {
		return nil, errors.New("invalid job output context")
	}
	return DecryptBound(key, strings.TrimPrefix(value, "v1:"), []byte("nexus:job-output:v1\x00"+id+"\x00"+server))
}
