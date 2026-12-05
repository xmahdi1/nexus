package toolruntime

import (
	"context"
	"encoding/json"
	"time"
)

const vaultBootstrapRoute = "/v1/vault/bootstrap"
const vaultUnsealRoute = "/v1/vault/unseal"
const vaultCompleteRoute = "/v1/vault/complete"
const maxVaultEnvelope = 12336
const vaultSetupResponseTimeout = 35 * time.Second

func (c *Client) vaultOperatorClient() *Client {
	transport := c.transport.Clone()
	transport.ResponseHeaderTimeout = vaultSetupResponseTimeout
	client := *c.http
	client.Transport = transport
	client.Timeout = vaultSetupResponseTimeout + 2*time.Second
	return &Client{http: &client, transport: transport}
}

func (c *Client) postVaultSetup(ctx context.Context, route string, data []byte, limit int64) ([]byte, error) {
	setup := c.vaultOperatorClient()
	defer setup.Close()
	return setup.post(ctx, route, data, limit)
}

type VaultBootstrapRequest struct {
	Protocol    int    `json:"protocol"`
	Action      string `json:"action"`
	OperationID string `json:"operationId"`
	PublicKey   []byte `json:"publicKey"`
}

type VaultUnsealRequest struct {
	Protocol int    `json:"protocol"`
	First    string `json:"first"`
	Second   string `json:"second"`
}

func (request VaultUnsealRequest) valid() bool {
	return request.Protocol == Protocol && request.First != request.Second &&
		len(request.First) >= 20 && len(request.First) <= 172 &&
		len(request.Second) >= 20 && len(request.Second) <= 172
}

var vaultUnsealFields = map[string]bool{"protocol": true, "first": true, "second": true, "unsealed": true}

type vaultUnsealResponse struct {
	Protocol int  `json:"protocol"`
	Unsealed bool `json:"unsealed"`
}

type VaultCompleteRequest struct {
	VaultUnsealRequest
	OperationID string `json:"operationId"`
	RootToken   string `json:"rootToken"`
}

func (request VaultCompleteRequest) valid() bool {
	return request.VaultUnsealRequest.valid() && operationID.MatchString(request.OperationID) &&
		len(request.RootToken) > 0 && len(request.RootToken) <= 8192
}

var vaultCompleteFields = map[string]bool{
	"protocol": true, "first": true, "second": true, "operationId": true, "rootToken": true, "configured": true,
}

type vaultCompleteResponse struct {
	Protocol   int  `json:"protocol"`
	Configured bool `json:"configured"`
}

func (c *Client) CompleteVaultSetup(ctx context.Context, request VaultCompleteRequest) error {
	if !request.valid() {
		return ErrInput
	}
	data, _ := json.Marshal(request)
	defer clear(data)
	body, err := c.postVaultSetup(ctx, vaultCompleteRoute, data, 200)
	var response vaultCompleteResponse
	if err != nil || decodeFields(body, &response, vaultCompleteFields) != nil ||
		response.Protocol != Protocol || !response.Configured {
		return ErrUncertain
	}
	return nil
}

func (c *Client) UnsealVault(ctx context.Context, first, second string) error {
	request := VaultUnsealRequest{Protocol: Protocol, First: first, Second: second}
	if !request.valid() {
		return ErrInput
	}
	data, _ := json.Marshal(request)
	defer clear(data)
	body, err := c.post(ctx, vaultUnsealRoute, data, 200)
	var response vaultUnsealResponse
	if err != nil || decodeFields(body, &response, vaultUnsealFields) != nil ||
		response.Protocol != Protocol || !response.Unsealed {
		return ErrUncertain
	}
	return nil
}

func (request VaultBootstrapRequest) valid() bool {
	return request.Protocol == Protocol && operationID.MatchString(request.OperationID) &&
		len(request.PublicKey) == 32 && (request.Action == "initialize" || request.Action == "recover")
}

type vaultBootstrapResponse struct {
	Protocol    int    `json:"protocol"`
	OperationID string `json:"operationId"`
	Envelope    []byte `json:"envelope"`
}

var vaultBootstrapFields = map[string]bool{
	"protocol": true, "action": true, "operationId": true, "publicKey": true, "envelope": true,
}

// BootstrapVault transfers public key and ciphertext only. The caller must
// retain the same operation and recovery key if a reply is interrupted.
func (c *Client) BootstrapVault(ctx context.Context, request VaultBootstrapRequest) ([]byte, error) {
	if !request.valid() {
		return nil, ErrInput
	}
	data, _ := json.Marshal(request)
	body, err := c.postVaultSetup(ctx, vaultBootstrapRoute, data, 18000)
	if err != nil {
		return nil, ErrUncertain
	}
	var response vaultBootstrapResponse
	if decodeFields(body, &response, vaultBootstrapFields) != nil || response.Protocol != Protocol ||
		response.OperationID != request.OperationID || len(response.Envelope) <= 48 || len(response.Envelope) > maxVaultEnvelope {
		return nil, ErrUncertain
	}
	return response.Envelope, nil
}
