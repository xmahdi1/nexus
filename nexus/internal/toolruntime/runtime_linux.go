package toolruntime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/xmahdi1/nexus/internal/jobsupervisor"
)

type componentRecord struct {
	Revision    uint64 `json:"revision"`
	OperationID string `json:"operationId"`
	Requested   bool   `json:"requested"`
}

type toolsRecord struct {
	Installation   string          `json:"installation"`
	Ansible        componentRecord `json:"ansible"`
	Vault          componentRecord `json:"vault"`
	Network        networkRecord   `json:"network"`
	AnsibleImageID string          `json:"ansibleImageId,omitempty"`
	VaultService   vaultService    `json:"vaultService"`
}

type jobReceipt struct {
	Format       int                    `json:"format"`
	Installation string                 `json:"installation"`
	ID           string                 `json:"id"`
	Hash         string                 `json:"hash"`
	Invocation   string                 `json:"invocation"`
	Phase        string                 `json:"phase"`
	Deadline     time.Time              `json:"deadline"`
	Container    sandboxRef             `json:"container"`
	Snapshot     jobsupervisor.Snapshot `json:"snapshot"`
}

// DockerRuntime owns only this installation's fixed tool sandboxes. It never
// accepts a command or Docker configuration and never persists job stdin.
type DockerRuntime struct {
	cfg       Installation
	engine    *engine
	store     *receiptStore
	tools     toolsRecord
	mu        chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	active    map[string]bool
	vaultRoot string
}

func OpenDockerRuntime(ctx context.Context, cfg Installation, statePath string) (*DockerRuntime, error) {
	if os.Geteuid() != 0 {
		return nil, ErrUnsupported
	}
	return openDockerRuntime(ctx, cfg, statePath, 0)
}

func openDockerRuntime(ctx context.Context, cfg Installation, statePath string, uid uint32) (*DockerRuntime, error) {
	encoded, _ := json.Marshal(cfg)
	if _, err := ReadInstallation(encoded); err != nil {
		return nil, err
	}
	store, err := openReceiptStore(statePath, cfg.ID, uid)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	r := &DockerRuntime{cfg: cfg, store: store, engine: newEngine(), mu: make(chan struct{}, 1), ctx: lifetime, cancel: cancel, active: map[string]bool{}, vaultRoot: "/var/lib/nexus-vault"}
	complete := false
	defer func() {
		if !complete {
			r.Close()
		}
	}()
	if err := r.engine.probe(ctx); err != nil {
		return nil, err
	}
	data, err := store.read("tools.json")
	if errors.Is(err, errMissing) {
		r.tools = toolsRecord{Installation: cfg.ID}
		if err := store.write("tools.json", r.tools); err != nil {
			return nil, err
		}
	} else if err != nil || decodeRecord(data, &r.tools) != nil || r.tools.Installation != cfg.ID {
		return nil, ErrUnavailable
	}
	if _, err := store.jobs(); err != nil {
		return nil, err
	}
	complete = true
	return r, nil
}

func decodeRecord(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrUnavailable
	}
	return nil
}

func (r *DockerRuntime) lock(ctx context.Context) error {
	select {
	case r.mu <- struct{}{}:
		if ctx.Err() != nil || r.ctx.Err() != nil {
			<-r.mu
			return ErrUnavailable
		}
		return nil
	case <-ctx.Done():
		return ErrUnavailable
	case <-r.ctx.Done():
		return ErrUnavailable
	}
}

func (r *DockerRuntime) unlock() { <-r.mu }

func (r *DockerRuntime) Close() {
	r.cancel()
	r.mu <- struct{}{}
	defer r.unlock()
	r.wg.Wait()
	r.engine.http.CloseIdleConnections()
	r.store.close()
}

func (r *DockerRuntime) Reconcile(ctx context.Context, request Request) (Status, error) {
	if !request.valid() {
		return Status{}, ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return Status{}, err
	}
	defer r.unlock()
	record := &r.tools.Ansible
	if request.Tool == "vault" {
		record = &r.tools.Vault
	}
	if request.Action != "inspect" {
		requested := request.Action == "enable"
		if request.Revision < record.Revision || (request.Revision == record.Revision && (record.OperationID != request.OperationID || record.Requested != requested)) {
			return Status{}, ErrInput
		}
		if request.Revision > record.Revision {
			before := *record
			*record = componentRecord{Revision: request.Revision, OperationID: request.OperationID, Requested: requested}
			if err := r.store.write("tools.json", r.tools); err != nil {
				*record = before
				return Status{}, err
			}
		}
	}
	status := Status{Revision: record.Revision, Requested: record.Requested, State: "disabled"}
	if request.Tool == "vault" {
		return r.reconcileVault(ctx, request.Action, status), nil
	}
	if !record.Requested {
		active, _, err := r.capacity()
		if err != nil {
			return Status{}, err
		}
		if active > 0 {
			status.State = "stopping"
		}
		return status, nil
	}
	verify := r.verifyEnvironment
	if request.Action == "enable" {
		verify = r.checkEnvironment
	}
	if err := verify(ctx); err != nil {
		status.State, status.Reason = "degraded", "health_check"
		return status, nil
	}
	if err := r.ansibleNetwork(ctx, request.Action == "enable"); err != nil {
		status.State, status.Reason = "degraded", "operation_uncertain"
		return status, nil
	}
	status.State, status.Version = "ready", "2.22.0"
	return status, nil
}

func randomIdentity() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", ErrUnavailable
	}
	return hex.EncodeToString(value[:]), nil
}

func (r *DockerRuntime) verifyEnvironment(ctx context.Context) error {
	image, err := r.engine.resolveImage(ctx, r.cfg.ToolsImage)
	if err != nil || image != r.tools.AnsibleImageID {
		return ErrUnavailable
	}
	return nil
}

func (r *DockerRuntime) checkEnvironment(ctx context.Context) error {
	if r.verifyEnvironment(ctx) == nil {
		return nil
	}
	if err := r.cleanHealthProbes(ctx); err != nil {
		return err
	}
	id, err := randomIdentity()
	if err != nil {
		return err
	}
	program, _ := AnsibleProgram(r.cfg.ToolsImage)
	plan, err := r.engine.prepareSandbox(ctx, r.cfg, "ansible-health", id, id, "none")
	if err != nil {
		return err
	}
	// This probe has no stdin, network or privileges. Its identity is retained
	// before Docker creation just like a job, so a failed acknowledgement leaves
	// an inspectable owned object rather than an anonymous container.
	receipt := jobReceipt{Format: 1, Installation: r.cfg.ID, ID: id, Hash: jobsupervisor.Digest(program), Invocation: id, Phase: "health", Container: plan.ref, Snapshot: jobsupervisor.Snapshot{State: "unknown"}}
	if err := r.saveJob(receipt); err != nil {
		return err
	}
	ref, err := r.engine.createSandbox(ctx, plan)
	if err != nil {
		return err
	}
	receipt.Container = ref
	if err := r.saveJob(receipt); err != nil {
		return err
	}
	stream, err := r.engine.attachSandbox(ctx, ref, false)
	if err != nil {
		return err
	}
	defer stream.connection.Close()
	if err := r.engine.startSandbox(ctx, ref); err != nil {
		return err
	}
	output, err := stream.output(time.Now().Add(4 * time.Second))
	if err != nil {
		return err
	}
	var result struct {
		State, Version, LockHash string
		SSHAvailable             bool
	}
	if json.Unmarshal(output, &result) != nil || result.State != "ready" || result.Version != "2.22.0" || !result.SSHAvailable || !digest(result.LockHash) {
		return ErrUnavailable
	}
	state, err := r.engine.inspectSandbox(ctx, ref)
	for i := 0; err == nil && !state.empty() && i < 50; i++ {
		time.Sleep(10 * time.Millisecond)
		state, err = r.engine.inspectSandbox(ctx, ref)
	}
	if err != nil || !state.empty() || state.State.Status != "exited" || state.State.ExitCode != 0 {
		return ErrUnavailable
	}
	if err := r.engine.removeSandbox(ctx, ref); err != nil {
		return err
	}
	if err := r.store.removeJob(id); err != nil {
		return err
	}
	before := r.tools.AnsibleImageID
	r.tools.AnsibleImageID = ref.ImageID
	if err := r.store.write("tools.json", r.tools); err != nil {
		r.tools.AnsibleImageID = before
		return err
	}
	return nil
}

func (r *DockerRuntime) saveJob(receipt jobReceipt) error {
	return r.store.write("job-"+receipt.ID+".json", receipt)
}

func (r *DockerRuntime) job(id string) (jobReceipt, error) {
	var receipt jobReceipt
	data, err := r.store.read("job-" + id + ".json")
	if err != nil {
		return receipt, err
	}
	if decodeRecord(data, &receipt) != nil || receipt.Format != 1 || receipt.Installation != r.cfg.ID || receipt.ID != id || !operationID.MatchString(receipt.Invocation) || !digest(receipt.Hash) || receipt.Container.Labels["io.nexus.installation"] != r.cfg.ID || receipt.Container.Labels["io.nexus.job"] != id || receipt.Container.Labels["io.nexus.invocation"] != receipt.Invocation {
		return jobReceipt{}, ErrUnavailable
	}
	switch receipt.Phase {
	case "health":
		if receipt.Container.Labels["io.nexus.component"] != "ansible-health" {
			return jobReceipt{}, ErrUnavailable
		}
	case "creating", "created", "starting", "started", "finished":
		if receipt.Container.Labels["io.nexus.component"] != "ansible-job" || receipt.Deadline.IsZero() || (receipt.Phase == "finished") != receipt.Snapshot.Terminal() {
			return jobReceipt{}, ErrUnavailable
		}
	default:
		return jobReceipt{}, ErrUnavailable
	}
	return receipt, nil
}

func (r *DockerRuntime) capacity() (int, int, error) {
	ids, err := r.store.jobs()
	if err != nil {
		return 0, 0, err
	}
	active := 0
	for _, id := range ids {
		receipt, err := r.job(id)
		if err != nil {
			return 0, 0, err
		}
		if !receipt.Snapshot.Terminal() {
			active++
		}
	}
	return active, len(ids), nil
}

func (r *DockerRuntime) AnsibleJob(ctx context.Context, request JobRequest) (jobsupervisor.Snapshot, error) {
	unknown := jobsupervisor.Snapshot{State: "unknown"}
	if !request.valid() {
		return unknown, ErrInput
	}
	if err := r.lock(ctx); err != nil {
		return unknown, err
	}
	defer r.unlock()
	receipt, err := r.job(request.ID)
	if err == nil {
		if receipt.Hash != request.Hash || receipt.Phase == "health" || (request.InvocationID != "" && request.InvocationID != receipt.Invocation) {
			return unknown, ErrInput
		}
		return r.observe(ctx, receipt, request.Action)
	}
	if !errors.Is(err, errMissing) || request.Action != "start" {
		return unknown, ErrUnavailable
	}
	program, _ := AnsibleProgram(r.cfg.ToolsImage)
	if jobsupervisor.DigestWithInput(program, request.Input) != request.Hash {
		return unknown, ErrInput
	}
	if !r.tools.Ansible.Requested || r.verifyEnvironment(ctx) != nil || r.ansibleNetwork(ctx, false) != nil {
		return jobsupervisor.Snapshot{State: "unsupported", NoDispatch: true, Detail: "invalid_worker"}, nil
	}
	active, count, err := r.capacity()
	if err != nil {
		return unknown, err
	}
	if active >= 4 || count >= 1024 {
		return jobsupervisor.Snapshot{State: "capacity_exceeded", NoDispatch: true, Detail: "private_artifact_limit"}, nil
	}
	invocation, err := randomIdentity()
	if err != nil {
		return unknown, err
	}
	plan, err := r.engine.prepareSandbox(ctx, r.cfg, "ansible-job", request.ID, invocation, r.tools.Network.ID)
	if err != nil {
		return unknown, err
	}
	receipt = jobReceipt{Format: 1, Installation: r.cfg.ID, ID: request.ID, Hash: request.Hash, Invocation: invocation, Phase: "creating", Deadline: time.Now().Add(time.Duration(request.RuntimeSeconds) * time.Second), Container: plan.ref, Snapshot: unknown}
	if err := r.saveJob(receipt); err != nil {
		return unknown, err
	}
	ref, err := r.engine.createSandbox(ctx, plan)
	if err != nil {
		return unknown, err
	}
	receipt.Container, receipt.Phase = ref, "created"
	if err := r.saveJob(receipt); err != nil {
		return unknown, err
	}
	stream, err := r.engine.attachSandbox(ctx, ref, true)
	if err != nil {
		return unknown, err
	}
	started := false
	defer func() {
		if !started {
			_ = stream.connection.Close()
		}
	}()
	receipt.Phase = "starting"
	if err := r.saveJob(receipt); err != nil {
		return unknown, err
	}
	if err := r.engine.startSandbox(ctx, ref); err != nil {
		return unknown, err
	}
	if err := stream.input(request.Input); err != nil {
		return unknown, err
	}
	receipt.Phase = "started"
	receipt.Snapshot = jobsupervisor.Snapshot{State: "running", Verified: true, InvocationID: invocation}
	if err := r.saveJob(receipt); err != nil {
		return unknown, err
	}
	started = true
	r.active[receipt.ID] = true
	r.wg.Add(1)
	go r.capture(receipt, stream)
	return receipt.Snapshot, nil
}

func (r *DockerRuntime) observe(ctx context.Context, receipt jobReceipt, action string) (jobsupervisor.Snapshot, error) {
	if receipt.Snapshot.Terminal() {
		if action == "release" {
			if err := r.engine.removeSandbox(ctx, receipt.Container); err != nil && !errors.Is(err, errMissing) {
				return jobsupervisor.Snapshot{State: "unknown"}, err
			}
			if err := r.store.removeJob(receipt.ID); err != nil {
				return jobsupervisor.Snapshot{State: "unknown"}, err
			}
			receipt.Snapshot.Released = true
		}
		return receipt.Snapshot, nil
	}
	if action == "release" {
		return jobsupervisor.Snapshot{State: "unknown"}, ErrInput
	}
	state, err := r.engine.inspectSandbox(ctx, receipt.Container)
	if err != nil {
		return jobsupervisor.Snapshot{State: "unknown", InvocationID: receipt.Invocation}, err
	}
	if receipt.Container.ID == "" {
		receipt.Container.ID = state.ID
		if err := r.saveJob(receipt); err != nil {
			return jobsupervisor.Snapshot{State: "unknown"}, err
		}
	}
	if action != "cancel" && r.active[receipt.ID] && state.empty() {
		return jobsupervisor.Snapshot{State: "accepted", InvocationID: receipt.Invocation}, nil
	}
	if action == "cancel" {
		if state.State.Status == "created" {
			err = r.engine.removeSandbox(ctx, receipt.Container)
		} else {
			err = r.engine.stopSandbox(ctx, receipt.Container)
			if err == nil {
				state, err = r.engine.inspectSandbox(ctx, receipt.Container)
			}
		}
		if err != nil || !state.empty() {
			return jobsupervisor.Snapshot{State: "unknown", InvocationID: receipt.Invocation}, ErrUncertain
		}
		receipt.Snapshot = jobsupervisor.Snapshot{State: "cancelled", Verified: true, Empty: true, InvocationID: receipt.Invocation}
	} else if state.State.Status == "created" && (receipt.Phase == "creating" || receipt.Phase == "created") {
		receipt.Snapshot = jobsupervisor.Snapshot{State: "interrupted", Verified: true, Empty: true, InvocationID: receipt.Invocation, Detail: "missing_terminal_receipt"}
	} else if state.empty() && state.State.Status == "exited" {
		// A helper restart loses its in-memory stream. Container exit proves
		// termination, never the successful completion of the approved tasks.
		receipt.Snapshot = jobsupervisor.Snapshot{State: "interrupted", Verified: true, Empty: true, InvocationID: receipt.Invocation, ExitCode: &state.State.ExitCode, Detail: "missing_terminal_receipt"}
	} else if state.State.Running {
		return jobsupervisor.Snapshot{State: "running", Verified: true, InvocationID: receipt.Invocation}, nil
	} else {
		return jobsupervisor.Snapshot{State: "unknown", InvocationID: receipt.Invocation}, nil
	}
	receipt.Phase = "finished"
	if err := r.saveJob(receipt); err != nil {
		return jobsupervisor.Snapshot{State: "unknown"}, err
	}
	return receipt.Snapshot, nil
}

func (r *DockerRuntime) capture(receipt jobReceipt, stream *attachment) {
	defer r.wg.Done()
	defer stream.connection.Close()
	stop := context.AfterFunc(r.ctx, func() { _ = stream.connection.Close() })
	defer stop()
	output, readErr := stream.output(receipt.Deadline.Add(3 * time.Second))
	defer clear(output)
	if r.ctx.Err() != nil {
		return
	}
	// A concurrent request can hold the runtime lock until its own deadline.
	// Wait with the helper lifetime so a transient backlog cannot strand the
	// active marker and keep later observations from settling the receipt.
	if r.lock(r.ctx) != nil {
		return
	}
	defer r.unlock()
	defer delete(r.active, receipt.ID)
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	current, err := r.job(receipt.ID)
	if err != nil || current.Snapshot.Terminal() {
		return
	}
	state, err := r.engine.inspectSandbox(ctx, receipt.Container)
	stopRequested := false
	for i := 0; err == nil && !state.empty() && i < 50 && ctx.Err() == nil; i++ {
		if time.Now().After(receipt.Deadline) {
			if !stopRequested {
				stopRequested = true
				// If stopping lost its acknowledgement, inspect the exact
				// container. Do not submit a second stop in this loop.
				_ = r.engine.stopSandbox(ctx, receipt.Container)
			}
		}
		time.Sleep(20 * time.Millisecond)
		state, err = r.engine.inspectSandbox(ctx, receipt.Container)
	}
	if err != nil || !state.empty() || state.State.Status != "exited" {
		return
	}
	result := jobsupervisor.Snapshot{State: "interrupted", Verified: true, Empty: true, InvocationID: receipt.Invocation, ExitCode: &state.State.ExitCode, Detail: "missing_terminal_receipt"}
	if state.State.ExitCode == 124 || stopRequested {
		result.State, result.Detail = "timed_out", ""
	} else if readErr == nil && json.Valid(output) {
		result.State, result.Detail, result.Output = "exited", "", string(output)
		if state.State.ExitCode != 0 {
			result.State = "failed"
		}
	}
	current.Phase, current.Snapshot = "finished", result
	_ = r.saveJob(current)
}
