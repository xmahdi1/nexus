package toolruntime

import (
	"context"
	"encoding/json"

	"github.com/xmahdi1/nexus/internal/vault"
)

const vaultSnapshotRoute = "/v1/vault/snapshot"

type vaultSnapshotRequest struct {
	Protocol int `json:"protocol"`
}

func (c *Client) SnapshotVault(ctx context.Context) ([]byte, error) {
	input, _ := json.Marshal(vaultSnapshotRequest{Protocol: Protocol})
	return c.post(ctx, vaultSnapshotRoute, input, vault.MaxSnapshotBytes)
}
