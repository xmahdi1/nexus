package crypto

func EncryptAdGuardCredential(key []byte, profile, server string, value []byte) (string, error) {
	return EncryptBound(key, value, []byte("nexus:adguard-credential:v1\x00"+profile+"\x00"+server))
}

func DecryptAdGuardCredential(key []byte, profile, server, encrypted string) ([]byte, error) {
	return DecryptBound(key, encrypted, []byte("nexus:adguard-credential:v1\x00"+profile+"\x00"+server))
}
