package toolruntime

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const vaultTLSName = "vault.nexus.internal"
const vaultDataGroup = 1000

const vaultConfiguration = `ui = false
disable_mlock = true
api_addr = "https://vault.nexus.internal:8200"
cluster_addr = "https://vault.nexus.internal:8201"
storage "raft" {
  path = "/vault/file"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_min_version = "tls13"
  tls_cert_file = "/vault/nexus/server.pem"
  tls_key_file = "/vault/nexus/server-key.pem"
  tls_client_ca_file = "/vault/nexus/ca.pem"
  tls_require_and_verify_client_cert = true
  http_read_header_timeout = "5s"
  http_read_timeout = "15s"
  http_write_timeout = "30s"
}
`

func vaultCertTemplate(name string, now, expires time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, SerialNumber: serial.Add(serial, big.NewInt(1)),
		NotBefore: now.Add(-5 * time.Minute), NotAfter: expires,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}, nil
}

func vaultPEM(template, issuer *x509.Certificate, key, issuerKey *ecdsa.PrivateKey) ([]byte, []byte, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		return nil, nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(private)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), nil
}

type vaultCertificates struct {
	ca, caKey         []byte
	server, serverKey []byte
	client, clientKey []byte
}

func generateVaultCertificates(now time.Time) (vaultCertificates, error) {
	var material vaultCertificates
	ca, err := vaultCertTemplate("Nexus Vault installation CA", now, now.AddDate(5, 0, 0))
	if err != nil {
		return material, err
	}
	ca.IsCA, ca.MaxPathLenZero = true, true
	ca.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return material, err
	}
	material.ca, material.caKey, err = vaultPEM(ca, ca, caKey, caKey)
	if err != nil {
		return material, err
	}
	server, err := vaultCertTemplate(vaultTLSName, now, now.AddDate(0, 6, 0))
	if err != nil {
		return material, err
	}
	server.DNSNames = []string{vaultTLSName}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return material, err
	}
	material.server, material.serverKey, err = vaultPEM(server, ca, serverKey, caKey)
	if err != nil {
		return material, err
	}
	client, err := vaultCertTemplate("Nexus Vault controller", now, now.AddDate(0, 6, 0))
	if err != nil {
		return material, err
	}
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return material, err
	}
	material.client, material.clientKey, err = vaultPEM(client, ca, clientKey, caKey)
	return material, err
}

// seedVaultIdentity prepares a new sealed service identity before Docker sees
// the server mount. Retry keeps its original CA and keys.
func seedVaultIdentity(path string) error {
	parentInfo, err := os.Lstat(path)
	if err != nil || !privateDirectory(parentInfo, 0) {
		return ErrUnavailable
	}
	dest := filepath.Join(path, "identity")
	if info, err := os.Lstat(dest); err == nil {
		if !privateDirectory(info, 0) {
			return ErrUnavailable
		}
		_, _, err := vaultControllerIdentity(dest)
		return err
	} else if !os.IsNotExist(err) {
		return ErrUnavailable
	}
	material, err := generateVaultCertificates(time.Now())
	defer clear(material.caKey)
	defer clear(material.serverKey)
	defer clear(material.clientKey)
	if err != nil {
		return ErrUnavailable
	}
	staging, err := os.MkdirTemp(path, ".vault-identity-")
	if err != nil {
		return ErrUnavailable
	}
	defer os.RemoveAll(staging) // Only files created under this fresh directory.
	server := filepath.Join(staging, "server")
	controller := filepath.Join(staging, "controller")
	if os.Mkdir(server, 0750) != nil || os.Chown(server, 0, vaultDataGroup) != nil || os.Chmod(server, 0750) != nil ||
		os.Mkdir(controller, 0700) != nil {
		return ErrUnavailable
	}
	for _, file := range []struct {
		path string
		data []byte
	}{
		{"server/vault.hcl", []byte(vaultConfiguration)}, {"server/ca.pem", material.ca},
		{"server/server.pem", material.server}, {"server/server-key.pem", material.serverKey},
		{"controller/ca.pem", material.ca}, {"controller/ca-key.pem", material.caKey},
		{"controller/client.pem", material.client}, {"controller/client-key.pem", material.clientKey},
	} {
		target, err := os.OpenFile(filepath.Join(staging, file.path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return ErrUnavailable
		}
		_, writeErr := target.Write(file.data)
		if filepath.Dir(file.path) == "server" && writeErr == nil {
			writeErr = target.Chown(0, vaultDataGroup)
			if writeErr == nil {
				writeErr = target.Chmod(0640)
			}
		}
		syncErr, closeErr := target.Sync(), target.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			return ErrUnavailable
		}
	}
	for _, directory := range []string{server, controller, staging} {
		if err := syncVaultDirectory(directory); err != nil {
			return err
		}
	}
	if os.Rename(staging, dest) != nil {
		return ErrUnavailable
	}
	return syncVaultDirectory(path)
}

func syncVaultDirectory(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return ErrUnavailable
	}
	defer file.Close()
	return file.Sync()
}

func vaultControllerIdentity(identity string) ([]byte, tls.Certificate, error) {
	dir := filepath.Join(identity, "controller")
	info, err := os.Lstat(dir)
	if err != nil || !privateDirectory(info, 0) {
		return nil, tls.Certificate{}, ErrUnavailable
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, tls.Certificate{}, ErrUnavailable
	}
	defer root.Close()
	read := func(name string) ([]byte, error) {
		file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, ErrUnavailable
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !privateFileOwnedBy(info, 0) || info.Size() > 16384 {
			return nil, ErrUnavailable
		}
		data, err := io.ReadAll(io.LimitReader(file, 16385))
		if err != nil || len(data) > 16384 {
			clear(data)
			return nil, ErrUnavailable
		}
		return data, nil
	}
	ca, err := read("ca.pem")
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	cert, err := read("client.pem")
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	key, err := read("client-key.pem")
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, tls.Certificate{}, ErrUnavailable
	}
	return ca, pair, nil
}
