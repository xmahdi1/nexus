package crypto

func EncryptProxmoxToken(key []byte, profile, server string, value []byte) (string, error) {
	return EncryptBound(key, value, []byte("nexus:proxmox-token:v1\x00"+profile+"\x00"+server))
}

func DecryptProxmoxToken(key []byte, profile, server, encrypted string) ([]byte, error) {
	return DecryptBound(key, encrypted, []byte("nexus:proxmox-token:v1\x00"+profile+"\x00"+server))
}
