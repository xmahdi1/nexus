package toolruntime

import (
	"context"
	"encoding/json"

	"github.com/xmahdi1/nexus/internal/vault"
)

const vaultKVRoute = "/v1/vault/kv"
const maxVaultKVRequest = 70000
const maxVaultKVResponse = 1 << 20

type VaultKVRequest struct {
	Protocol int             `json:"protocol"`
	Action   string          `json:"action"`
	Path     string          `json:"path"`
	Version  *int            `json:"version,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
}

func (request VaultKVRequest) valid() bool {
	return request.Protocol == Protocol && vault.ValidateManagedKV(request.Action, request.Path, request.Version, request.Data) == nil
}

type vaultKVResponse struct {
	Protocol int             `json:"protocol"`
	Result   *vault.KVResult `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
}

func (c *Client) VaultKV(ctx context.Context, request VaultKVRequest) (vault.KVResult, error) {
	var empty vault.KVResult
	if !request.valid() {
		return empty, ErrInput
	}
	data, _ := json.Marshal(request)
	defer clear(data)
	body, err := c.post(ctx, vaultKVRoute, data, maxVaultKVResponse)
	defer clear(body)
	var response vaultKVResponse
	if err != nil || json.Unmarshal(body, &response) != nil || response.Protocol != Protocol {
		return empty, ErrUncertain
	}
	switch response.Error {
	case "conflict":
		return empty, vault.ErrConflict
	case "restore_pending":
		return empty, ErrVaultRestorePending
	case "not_found":
		return empty, vault.ErrNotFound
	case "denied":
		return empty, vault.ErrDenied
	case "invalid":
		return empty, ErrInput
	case "":
		if response.Result != nil {
			return *response.Result, nil
		}
	}
	return empty, ErrUncertain
}
