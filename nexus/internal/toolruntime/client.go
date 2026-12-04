package toolruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/jobsupervisor"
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
	body, err := c.post(ctx, "/v1/component", data, maxResponse)
	if err != nil {
		return Status{}, failure
	}
	var response response
	if decode(body, &response) != nil || response.Protocol != Protocol || response.OperationID != request.OperationID || response.Error != "" || response.Status == nil || !response.Status.valid() {
		return Status{}, failure
	}
	return *response.Status, nil
}

func (c *Client) post(ctx context.Context, path string, data []byte, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nexus-runtime"+path, bytes.NewReader(data))
	if err != nil {
		return nil, ErrInput
	}
	request.Header.Set("Content-Type", "application/json")
	return c.receive(request, limit)
}

func (c *Client) receive(request *http.Request, limit int64) ([]byte, error) {
	request.GetBody = nil // A stale connection must never trigger a mutation replay.
	result, err := c.http.Do(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer result.Body.Close()
	body, err := io.ReadAll(io.LimitReader(result.Body, limit+1))
	if err != nil || int64(len(body)) > limit || result.StatusCode != 200 {
		clear(body)
		return nil, ErrUnavailable
	}
	return body, nil
}

// ExecuteAnsible implements the existing job service's local transport. Private
// input is sent once over the authenticated Unix socket, never in argv or URLs.
func (c *Client) ExecuteAnsible(ctx context.Context, request jobsupervisor.Request) (jobsupervisor.Snapshot, error) {
	input := JobRequest{Protocol: Protocol, Action: request.Action, ID: request.ID, Hash: request.Hash, InvocationID: request.InvocationID, Input: request.Input, RuntimeSeconds: request.RuntimeSeconds}
	invalid := !input.valid() || request.Worker != ""
	if request.Action == "start" {
		image := strings.TrimPrefix(request.Command, "nexus:managed-ansible:v1:")
		program, err := AnsibleProgram(image)
		invalid = invalid || err != nil || program != request.Command || request.Isolation != "ansible" || jobsupervisor.DigestWithInput(program, request.Input) != request.Hash
	} else {
		invalid = invalid || request.Command != "" || request.Isolation != ""
	}
	if invalid {
		return jobsupervisor.Snapshot{State: "unknown"}, ErrInput
	}
	if request.Action == "start" && request.BeforeDispatch != nil && !request.BeforeDispatch() {
		return jobsupervisor.Snapshot{State: "not_started", NoDispatch: true, Released: true, Detail: "execution_authority_changed"}, nil
	}
	failure := ErrUnavailable
	if request.Action == "start" || request.Action == "cancel" || request.Action == "release" {
		failure = ErrUncertain
	}
	data, _ := json.Marshal(input)
	defer clear(data)
	body, err := c.post(ctx, "/v1/ansible/job", data, maxJobResponse)
	if err != nil {
		return jobsupervisor.Snapshot{State: "unknown"}, failure
	}
	defer clear(body)
	var response jobResponse
	if decodeFields(body, &response, jobFields) != nil || response.Protocol != Protocol || response.ID != input.ID || response.Hash != input.Hash || response.Snapshot == nil || (input.InvocationID != "" && response.Snapshot.InvocationID != input.InvocationID) {
		return jobsupervisor.Snapshot{State: "unknown"}, failure
	}
	result, err := jobsupervisor.ValidateSnapshot(request, *response.Snapshot)
	if err != nil {
		return jobsupervisor.Snapshot{State: "unknown"}, failure
	}
	return result, nil
}

func writeResponse(w http.ResponseWriter, result response) { _ = json.NewEncoder(w).Encode(result) }
