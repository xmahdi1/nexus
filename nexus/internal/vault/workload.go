package vault

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// WorkloadGrant is the current approval for one connected service. The relay
// obtains it by the saved connection ID, independently of request headers.
type WorkloadGrant struct {
	Path              string
	ClientCertificate [32]byte
	ExpiresAt         time.Time
}

type WorkloadAccess func(context.Context) (WorkloadGrant, error)
type WorkloadSecret func(context.Context, string) (KVResult, error)

// NewWorkloadServer serves the KV v2 read API for a single approved secret on
// an owned private connection. Serve it on the registered workload's listener.
func NewWorkloadServer(identity tls.Certificate, load WorkloadAccess, read WorkloadSecret) (*http.Server, error) {
	if len(identity.Certificate) == 0 || identity.PrivateKey == nil || load == nil || read == nil {
		return nil, errors.New("Vault workload identity or grant is unavailable")
	}
	verify := func(ctx context.Context, peer *x509.Certificate) (WorkloadGrant, error) {
		now := time.Now()
		if peer == nil || peer.IsCA || now.Before(peer.NotBefore) || !now.Before(peer.NotAfter) {
			return WorkloadGrant{}, ErrDenied
		}
		grant, err := load(ctx)
		if err != nil || ctx.Err() != nil || !safeKVPath(grant.Path, false) || !time.Now().Before(grant.ExpiresAt) {
			return WorkloadGrant{}, ErrDenied
		}
		pin := sha256.Sum256(peer.Raw)
		if subtle.ConstantTimeCompare(pin[:], grant.ClientCertificate[:]) != 1 {
			return WorkloadGrant{}, ErrDenied
		}
		return grant, nil
	}
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &http.Server{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity},
			ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
			// Use TLS 1.3 groups supported by the workload clients as well as Go.
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return ErrDenied
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_, err := verify(ctx, state.PeerCertificates[0])
				return err
			},
		},
		Protocols: &protocols, MaxHeaderBytes: 4096,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 12 * time.Second, IdleTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				http.Error(w, "Vault connection denied", http.StatusForbidden)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			peer := r.TLS.PeerCertificates[0]
			grant, err := verify(ctx, peer)
			if err != nil {
				http.Error(w, "Vault connection denied", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodGet || r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery ||
				r.URL.EscapedPath() != "/v1/"+ManagedSecretMount+"/data/"+grant.Path {
				http.NotFound(w, r)
				return
			}
			secret, err := read(ctx, grant.Path)
			defer clear(secret.Data)
			current, accessErr := verify(ctx, peer)
			if accessErr != nil || current != grant {
				http.Error(w, "Vault connection denied", http.StatusForbidden)
				return
			}
			if errors.Is(err, ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			if err != nil || secret.Metadata == nil || secret.Metadata.Version <= 0 ||
				len(secret.Data) > 1<<20 || !json.Valid(secret.Data) {
				http.Error(w, "Vault is unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"data": secret.Data, "metadata": secret.Metadata,
			}})
		}),
	}, nil
}
