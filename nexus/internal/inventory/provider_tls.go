package inventory

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"
)

var inventoryTLSName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
var errInventoryCA = errors.New("invalid inventory CA certificates")

func inventoryTLSRoots(source string) (*x509.CertPool, error) {
	if source == "" {
		return nil, nil
	}
	if len(source) > 24<<10 {
		return nil, errInventoryCA
	}
	pool := x509.NewCertPool()
	data := []byte(strings.TrimSpace(source))
	for len(data) != 0 {
		if !strings.HasPrefix(string(data), "-----BEGIN CERTIFICATE-----") {
			return nil, errInventoryCA
		}
		cert, tail := pem.Decode(data)
		if cert == nil || cert.Type != "CERTIFICATE" || len(cert.Headers) != 0 {
			return nil, errInventoryCA
		}
		parsed, err := x509.ParseCertificate(cert.Bytes)
		if err != nil || !parsed.IsCA {
			return nil, errInventoryCA
		}
		pool.AddCert(parsed)
		data = []byte(strings.TrimSpace(string(tail)))
	}
	if strings.TrimSpace(source) == "" {
		return nil, errInventoryCA
	}
	return pool, nil
}
