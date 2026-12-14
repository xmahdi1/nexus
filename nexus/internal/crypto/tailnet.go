package crypto

func EncryptTailnetCredential(key []byte, profile, binding string, value []byte) (string, error) {
	return EncryptBound(key, value, []byte("nexus:tailnet-credential:v1\x00"+profile+"\x00"+binding))
}

func DecryptTailnetCredential(key []byte, profile, binding, encrypted string) ([]byte, error) {
	return DecryptBound(key, encrypted, []byte("nexus:tailnet-credential:v1\x00"+profile+"\x00"+binding))
}
