package crypto

func EncryptPowerDNSCredential(key []byte, profile, server string, value []byte) (string, error) {
	return EncryptBound(key, value, []byte("nexus:powerdns-credential:v1\x00"+profile+"\x00"+server))
}

func DecryptPowerDNSCredential(key []byte, profile, server, encrypted string) ([]byte, error) {
	return DecryptBound(key, encrypted, []byte("nexus:powerdns-credential:v1\x00"+profile+"\x00"+server))
}
