package crypto

func EncryptPiHoleCredential(key []byte, profile, server string, value []byte) (string, error) {
	return EncryptBound(key, value, []byte("nexus:pihole-credential:v1\x00"+profile+"\x00"+server))
}

func DecryptPiHoleCredential(key []byte, profile, server, encrypted string) ([]byte, error) {
	return DecryptBound(key, encrypted, []byte("nexus:pihole-credential:v1\x00"+profile+"\x00"+server))
}
