package toolruntime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/jobsupervisor"
)

const maxJobRequest = 140 * 1024
const maxJobResponse = 100 * 1024

// JobRequest is private stdin plus fixed execution identity. It carries no
// command, worker code, image, mount, socket, network or host execution settings.
type JobRequest struct {
	Protocol       int    `json:"protocol"`
	Action         string `json:"action"`
	ID             string `json:"id"`
	Hash           string `json:"hash"`
	InvocationID   string `json:"invocationID"`
	Input          []byte `json:"input,omitempty"`
	RuntimeSeconds int    `json:"runtimeSeconds,omitempty"`
}

type jobResponse struct {
	Protocol int                     `json:"protocol"`
	ID       string                  `json:"id"`
	Hash     string                  `json:"hash"`
	Snapshot *jobsupervisor.Snapshot `json:"snapshot"`
}

type JobBackend interface {
	// AnsibleJob persists a reservation before mutation. Input must never be
	// written to the ledger, Docker metadata, ordinary logs or process arguments.
	AnsibleJob(context.Context, JobRequest) (jobsupervisor.Snapshot, error)
}

var jobFields = map[string]bool{
	"protocol": true, "action": true, "id": true, "hash": true, "invocationID": true,
	"input": true, "runtimeSeconds": true, "snapshot": true, "state": true,
	"verified": true, "empty": true, "exitCode": true, "output": true, "truncated": true,
	"released": true, "detail": true, "noDispatch": true,
}

func digest(value string) bool {
	return len(value) == 64 && strings.Trim(value, "abcdef0123456789") == ""
}

// AnsibleProgram binds approvals and receipt hashes to the installed image.
// It identifies immutable code; the helper never interprets it as a command.
func AnsibleProgram(image string) (string, error) {
	if !imageDigest.MatchString(image) {
		return "", ErrInput
	}
	return "nexus:managed-ansible:v1:" + image, nil
}

func (r JobRequest) valid() bool {
	if r.Protocol != Protocol || !operationID.MatchString(r.ID) || !digest(r.Hash) || (r.InvocationID != "" && !operationID.MatchString(r.InvocationID)) {
		return false
	}
	switch r.Action {
	case "start":
		if r.InvocationID != "" || len(r.Input) == 0 || len(r.Input) > jobsupervisor.MaxPrivateInput || r.RuntimeSeconds < 10 || r.RuntimeSeconds > 600 {
			return false
		}
		// Match Python's exact field names and last-value JSON semantics. The
		// outer deadline must remain valid if the helper itself restarts.
		var envelope, options map[string]json.RawMessage
		var id string
		var timeout int
		return json.Unmarshal(r.Input, &envelope) == nil && json.Unmarshal(envelope["id"], &id) == nil && id == r.ID && json.Unmarshal(envelope["options"], &options) == nil && json.Unmarshal(options["timeoutSeconds"], &timeout) == nil && timeout == r.RuntimeSeconds
	case "inspect", "cancel", "release":
		return len(r.Input) == 0 && r.RuntimeSeconds == 0
	default:
		return false
	}
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJobRequest))
	var request JobRequest
	if err != nil || decodeFields(data, &request, jobFields) != nil || !request.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer clear(request.Input)
	defer clear(data)
	program, err := AnsibleProgram(s.ToolsImage)
	if s.Jobs == nil || err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if request.Action == "start" && jobsupervisor.DigestWithInput(program, request.Input) != request.Hash {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := s.Jobs.AnsibleJob(ctx, request)
	if err == nil {
		result, err = jobsupervisor.ValidateSnapshot(jobsupervisor.Request{Action: request.Action}, result)
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	encoded, err := json.Marshal(jobResponse{Protocol: Protocol, ID: request.ID, Hash: request.Hash, Snapshot: &result})
	if err != nil || len(encoded) > maxJobResponse {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer clear(encoded)
	_, _ = w.Write(encoded)
}
