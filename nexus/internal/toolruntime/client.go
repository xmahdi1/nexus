package toolruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"
)

type Client struct {
	http      *http.Client
	transport *http.Transport
}

func NewClient(socket string, helperUID uint32) (*Client, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || len(socket) > 107 {
		return nil, ErrInput
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			connection, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, err
			}
			if !peerUID(connection.(*net.UnixConn), helperUID) {
				_ = connection.Close()
				return nil, ErrUnavailable
			}
			return connection, nil
		},
		MaxConnsPerHost: 2, MaxIdleConnsPerHost: 1, IdleConnTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 7 * time.Second,
	}
	return &Client{http: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, transport: transport}, nil
}
func (c *Client) Close() { c.transport.CloseIdleConnections() }

// Call sends exactly once. Any unconfirmed mutation requires inspection, never
// an automatic retry, even when the helper's response could not be decoded.
func (c *Client) Call(ctx context.Context, request Request) (Status, error) {
	if !request.valid() {
		return Status{}, ErrInput
	}
	failure := ErrUnavailable
	if request.Action != "inspect" {
		failure = ErrUncertain
	}
	data, _ := json.Marshal(request)
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nexus-runtime/v1/component", bytes.NewReader(data))
	if err != nil {
		return Status{}, ErrInput
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.GetBody = nil // Do not let net/http replay a failed request on a reused connection.
	result, err := c.http.Do(httpRequest)
	if err != nil {
		return Status{}, failure
	}
	defer result.Body.Close()
	body, err := io.ReadAll(io.LimitReader(result.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse || result.StatusCode != 200 {
		return Status{}, failure
	}
	var response response
	if decode(body, &response) != nil || response.Protocol != Protocol || response.OperationID != request.OperationID || response.Error != "" || response.Status == nil || !response.Status.valid() {
		return Status{}, failure
	}
	return *response.Status, nil
}

func writeResponse(w http.ResponseWriter, result response) { _ = json.NewEncoder(w).Encode(result) }
