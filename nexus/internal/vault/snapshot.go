package vault

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// MaxSnapshotBytes bounds the in-memory owner download on either side of the
// runtime socket. Store large clusters' snapshots with Vault operator tooling.
const MaxSnapshotBytes = 16 << 20

const snapshotPath = "/v1/sys/storage/raft/snapshot"

var errSnapshot = errors.New("Vault snapshot was unavailable, incomplete or exceeded the download limit")

func VerifySnapshotCredential(ctx context.Context, client *http.Client, profile Profile) error {
	token, err := managedCertificateToken(ctx, client, profile, "snapshot", snapshotPolicyName)
	if err != nil {
		return err
	}
	return RevokeVaultToken(ctx, client, profile, token)
}

// ManagedSnapshot reads an original Vault Raft snapshot without a root token.
// The snapshot includes sensitive state and must stay in owner-controlled storage.
func ManagedSnapshot(ctx context.Context, client *http.Client, profile Profile) ([]byte, error) {
	token, err := managedCertificateToken(ctx, client, profile, "snapshot", snapshotPolicyName)
	if err != nil {
		return nil, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = RevokeVaultToken(cleanup, client, profile, token)
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+profile.TLSName+snapshotPath, nil)
	if err != nil {
		return nil, ErrInvalidAdmin
	}
	request.Header.Set("X-Vault-Token", token)
	request.Header.Set("Accept-Encoding", "identity")
	strict := *client
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := strict.Do(request)
	if err != nil {
		return nil, errSnapshot
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return nil, ErrDenied
	}
	if response.StatusCode != http.StatusOK || response.ContentLength > MaxSnapshotBytes {
		return nil, errSnapshot
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxSnapshotBytes+1))
	if err != nil || len(data) < 3 || len(data) > MaxSnapshotBytes || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
		clear(data)
		return nil, errSnapshot
	}
	return data, nil
}
