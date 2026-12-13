package crypto

func EncryptOPNsenseCredential(key []byte, profile, server string, value []byte) (string, error) {
	return EncryptBound(key, value, []byte("nexus:opnsense-credential:v1\x00"+profile+"\x00"+server))
}

func DecryptOPNsenseCredential(key []byte, profile, server, encrypted string) ([]byte, error) {
	return DecryptBound(key, encrypted, []byte("nexus:opnsense-credential:v1\x00"+profile+"\x00"+server))
}
