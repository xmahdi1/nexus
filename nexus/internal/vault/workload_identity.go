package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"
)

// WorkloadIdentity keeps the two TLS roles separate. Only Trust, ClientCert
// and ClientKey are installed with the selected application on the target.
type WorkloadIdentity struct {
	Trust      []byte `json:"trust"`
	ServerCert []byte `json:"serverCert"`
	ServerKey  []byte `json:"serverKey"`
	ClientCert []byte `json:"clientCert"`
	ClientKey  []byte `json:"clientKey"`
}

func (i *WorkloadIdentity) Clear() {
	clear(i.ServerKey)
	clear(i.ClientKey)
}

func (i WorkloadIdentity) ServerTLS() (tls.Certificate, error) {
	return tls.X509KeyPair(i.ServerCert, i.ServerKey)
}

func (i WorkloadIdentity) PeerFingerprint() ([32]byte, error) {
	peer, rest := pem.Decode(i.ClientCert)
	if peer == nil || peer.Type != "CERTIFICATE" || len(rest) != 0 {
		return [32]byte{}, errors.New("the Vault workload certificate is invalid")
	}
	return sha256.Sum256(peer.Bytes), nil
}

// IssueWorkloadIdentity creates an installation-local CA for this connection.
// Its private key is temporary. The client certificate has a separate key and
// can be rotated without replacing the application's pinned server trust.
func IssueWorkloadIdentity(id string, now, expires time.Time) (WorkloadIdentity, error) {
	var result WorkloadIdentity
	if WorkloadSocket(id) == "" || !expires.After(now) || expires.Sub(now) > 366*24*time.Hour {
		return result, errors.New("invalid Vault workload identity")
	}
	ca, err := workloadCertificateTemplate("Nexus Vault connection "+id, now, now.AddDate(2, 0, 0))
	if err != nil {
		return result, err
	}
	ca.IsCA, ca.MaxPathLenZero = true, true
	ca.KeyUsage = x509.KeyUsageCertSign
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return result, err
	}
	defer clear(signer)
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, signer)
	if err != nil {
		return result, err
	}
	// Use the issued CA's generated subject key ID when signing the leaf.
	// OpenSSL's strict verifier requires a matching authority key ID.
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		return result, err
	}
	result.Trust = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	server, err := workloadCertificateTemplate("Nexus Vault relay", now, ca.NotAfter)
	if err != nil {
		return result, err
	}
	server.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	result.ServerCert, result.ServerKey, err = workloadCertificatePEM(server, issuer, signer)
	if err != nil {
		return result, err
	}
	result.ClientCert, result.ClientKey, err = IssueWorkloadClient(id, now, expires)
	if err != nil {
		result.Clear()
		return WorkloadIdentity{}, err
	}
	return result, nil
}

func IssueWorkloadClient(id string, now, expires time.Time) (cert, key []byte, err error) {
	if WorkloadSocket(id) == "" || !expires.After(now) || expires.Sub(now) > 366*24*time.Hour {
		return nil, nil, errors.New("invalid Vault workload identity")
	}
	client, err := workloadCertificateTemplate("Nexus workload "+id, now, expires)
	if err != nil {
		return nil, nil, err
	}
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	return workloadCertificatePEM(client, client, nil)
}

func workloadCertificateTemplate(name string, now, expires time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, SerialNumber: serial.Add(serial, big.NewInt(1)),
		NotBefore: now.Add(-time.Minute), NotAfter: expires,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}, nil
}

func workloadCertificatePEM(template, issuer *x509.Certificate, signer ed25519.PrivateKey) (cert, key []byte, err error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	defer clear(private)
	if signer == nil {
		signer = private
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, signer)
	if err != nil {
		return nil, nil, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	defer clear(privateDER)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), nil
}
