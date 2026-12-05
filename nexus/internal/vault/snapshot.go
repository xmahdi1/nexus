package vault

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// MaxSnapshotBytes bounds the in-memory owner download on either side of the
// runtime socket. Store large clusters' snapshots with Vault operator tooling.
const MaxSnapshotBytes = 16 << 20
const MaxSnapshotUpload = MaxSnapshotBytes + 8192

const snapshotPath = "/v1/sys/storage/raft/snapshot"

var errSnapshot = errors.New("Vault snapshot was unavailable, incomplete or exceeded the download limit")

func VerifySnapshotCredentials(ctx context.Context, client *http.Client, profile Profile) error {
	for _, role := range []struct{ name, policy string }{
		{"snapshot", snapshotPolicyName}, {"snapshot-restore", restorePolicyName},
	} {
		token, err := managedCertificateToken(ctx, client, profile, role.name, role.policy)
		if err != nil {
			return err
		}
		if err := RevokeVaultToken(ctx, client, profile, token); err != nil {
			return err
		}
	}
	return nil
}

// ManagedSnapshot reads an original Vault Raft snapshot without a root token.
// The snapshot includes sensitive state and must stay in owner-controlled storage.
func ManagedSnapshot(ctx context.Context, client *http.Client, profile Profile) ([]byte, error) {
	token, err := managedCertificateToken(ctx, client, profile, "snapshot", snapshotPolicyName)
	if err != nil {
		return nil, err
	}
	defer releaseSnapshotToken(ctx, client, profile, token)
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
	if err != nil || !ValidSnapshot(data) {
		clear(data)
		return nil, errSnapshot
	}
	return data, nil
}

// ValidSnapshot performs the cheap transport checks before Vault validates the
// archive and its sealed checksums.
func ValidSnapshot(data []byte) bool {
	return len(data) >= 3 && len(data) <= MaxSnapshotBytes && data[0] == 0x1f && data[1] == 0x8b && data[2] == 8
}

// RestoreManagedSnapshot submits the checked restore operation once. Success
// means Vault accepted the archive. Vault applies it in the background.
func RestoreManagedSnapshot(ctx context.Context, client *http.Client, profile Profile, archive []byte) error {
	if !ValidSnapshot(archive) {
		return ErrInvalidAdmin
	}
	token, err := managedCertificateToken(ctx, client, profile, "snapshot-restore", restorePolicyName)
	if err != nil {
		return err
	}
	defer releaseSnapshotToken(ctx, client, profile, token)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+profile.TLSName+snapshotPath, bytes.NewReader(archive))
	if err != nil {
		return ErrInvalidAdmin
	}
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("X-Vault-Token", token)
	strict := *client
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := strict.Do(request)
	if err != nil {
		return ErrRemoteUnknown
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusBadRequest:
		return ErrInvalidAdmin
	case http.StatusForbidden:
		return ErrDenied
	default:
		return ErrRemoteUnknown
	}
}

func releaseSnapshotToken(ctx context.Context, client *http.Client, profile Profile, token string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = RevokeVaultToken(cleanup, client, profile, token)
}
