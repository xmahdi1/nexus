package toolruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/xmahdi1/nexus/internal/vault"
)

const vaultRestoreRoute = "/v1/vault/restore"
const vaultRestoreStatusRoute = "/v1/vault/restore-status"
const vaultRestoreVerifyRoute = "/v1/vault/restore-verify"
const vaultRestoreOperationHeader = "X-Nexus-Vault-Restore"
const vaultPreviousRestoreHeader = "X-Nexus-Vault-Previous-Restore"

var ErrVaultRestorePending = errors.New("Vault restore is awaiting review")

type VaultRestoreStatus struct {
	OperationID string `json:"operationId,omitempty"`
	State       string `json:"state"`
}

func (s VaultRestoreStatus) valid() bool {
	if s.State == "idle" {
		return s.OperationID == ""
	}
	switch s.State {
	case "submitted", "unconfirmed", "rejected", "reviewed":
		return operationID.MatchString(s.OperationID)
	default:
		return false
	}
}

type vaultRestoreRequest struct {
	Protocol    int    `json:"protocol"`
	OperationID string `json:"operationId,omitempty"`
}

type vaultRestoreResult struct {
	Protocol int                `json:"protocol"`
	Status   VaultRestoreStatus `json:"status"`
}

func ValidVaultRestoreOperation(operation, previous string) bool {
	return operationID.MatchString(operation) && operation != previous && (previous == "" || operationID.MatchString(previous))
}

func (c *Client) RestoreVault(ctx context.Context, operation, previous string, archive []byte) (VaultRestoreStatus, error) {
	if !ValidVaultRestoreOperation(operation, previous) || !vault.ValidSnapshot(archive) {
		return VaultRestoreStatus{}, ErrInput
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nexus-runtime"+vaultRestoreRoute, bytes.NewReader(archive))
	if err != nil {
		return VaultRestoreStatus{}, ErrInput
	}
	request.Header.Set(vaultRestoreOperationHeader, operation)
	request.Header.Set(vaultPreviousRestoreHeader, previous)
	request.Header.Set("Content-Type", "application/octet-stream")
	client := c.vaultOperatorClient()
	defer client.Close()
	data, err := client.receive(request, maxResponse)
	return decodeRestoreResult(data, err, operation)
}

func (c *Client) VaultRestoreStatus(ctx context.Context) (VaultRestoreStatus, error) {
	data, _ := json.Marshal(vaultRestoreRequest{Protocol: Protocol})
	result, err := c.post(ctx, vaultRestoreStatusRoute, data, maxResponse)
	return decodeRestoreResult(result, err, "")
}

func (c *Client) ReviewVaultRestore(ctx context.Context, operation string) (VaultRestoreStatus, error) {
	if !operationID.MatchString(operation) {
		return VaultRestoreStatus{}, ErrInput
	}
	data, _ := json.Marshal(vaultRestoreRequest{Protocol: Protocol, OperationID: operation})
	result, err := c.post(ctx, vaultRestoreVerifyRoute, data, maxResponse)
	return decodeRestoreResult(result, err, operation)
}

func decodeRestoreResult(data []byte, err error, operation string) (VaultRestoreStatus, error) {
	var result vaultRestoreResult
	if err != nil || decodeRecord(data, &result) != nil || result.Protocol != Protocol || !result.Status.valid() ||
		(operation != "" && result.Status.OperationID != operation) {
		return VaultRestoreStatus{}, ErrUncertain
	}
	return result.Status, nil
}
