package inventory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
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

func inventoryHTTPSClient(ca, tlsName, endpoint string, dial func(context.Context, string, string) (net.Conn, error)) (*http.Client, error) {
	roots, err := inventoryTLSRoots(ca)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: tlsName},
			DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx, "tcp", endpoint)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func validInventoryEndpoint(address string, port int, name, ca string, keepCA bool) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || port < 1 || port > 65535 ||
		(!inventoryTLSName.MatchString(name) && net.ParseIP(name) == nil) || (keepCA && ca != "") {
		return netip.Addr{}, false
	}
	_, err = inventoryTLSRoots(ca)
	return ip.Unmap(), err == nil
}

var inventoryDNSName = regexp.MustCompile(`^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func normalizedInventoryDNSName(raw string) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if len(name) > 253 || !inventoryDNSName.MatchString(name) {
		return ""
	}
	return name
}
