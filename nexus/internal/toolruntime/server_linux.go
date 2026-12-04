package toolruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/xmahdi1/nexus/internal/vault"
	"golang.org/x/sys/unix"
)

type Backend interface {
	// Reconcile must persist operation identity before admitting any mutation.
	// A lost response never grants permission to repeat an operation.
	Reconcile(context.Context, Request) (Status, error)
}

type vaultBootstrapBackend interface {
	BootstrapVault(context.Context, VaultBootstrapRequest) ([]byte, error)
	UnsealVault(context.Context, VaultUnsealRequest) error
	CompleteVaultSetup(context.Context, VaultCompleteRequest) error
	VaultKV(context.Context, VaultKVRequest) (vault.KVResult, error)
	SnapshotVault(context.Context) ([]byte, error)
	RestoreVault(context.Context, string, string, []byte) (VaultRestoreStatus, error)
	VaultRestoreStatus(context.Context, string) (VaultRestoreStatus, error)
}

type Server struct {
	APIUID  uint32
	Backend Backend
	Jobs    JobBackend
	// ToolsImage comes only from the read-only installation configuration.
	ToolsImage    string
	collections   *collectionCache
	vault         vaultBootstrapBackend
	restoreUpload sync.Mutex
}

// Serve accepts only kernel-authenticated Unix peers with the configured API
// UID. It has no TCP listener and never trusts a claimed UID in HTTP headers.
// The installer owns the nonwritable socket directory and socket permissions.
func (s *Server) Serve(ctx context.Context, listener *net.UnixListener) error {
	if s.APIUID == 0 || s.Backend == nil {
		return ErrInput
	}
	peers := &peerListener{UnixListener: listener, uid: s.APIUID, slots: make(chan struct{}, 8)}
	server := &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 4096,
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err := server.Serve(peers)
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	fail := func(code int, reason string) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"protocol":1,"operationId":"","error":"` + reason + `"}`))
	}
	if (r.URL.Path != "/v1/component" && r.URL.Path != "/v1/ansible/job" && r.URL.Path != collectionRoute &&
		r.URL.Path != vaultBootstrapRoute && r.URL.Path != vaultUnsealRoute && r.URL.Path != vaultCompleteRoute &&
		r.URL.Path != vaultKVRoute && r.URL.Path != vaultSnapshotRoute && r.URL.Path != vaultRestoreRoute &&
		r.URL.Path != vaultRestoreStatusRoute && r.URL.Path != vaultRestoreVerifyRoute) || r.URL.RawQuery != "" {
		fail(404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		fail(405, "method_not_allowed")
		return
	}
	if r.URL.Path == collectionRoute {
		s.handleCollection(w, r)
		return
	}
	if r.URL.Path == vaultRestoreRoute {
		s.handleVaultRestore(w, r)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		fail(415, "content_type")
		return
	}
	if r.URL.Path == "/v1/ansible/job" {
		s.handleJob(w, r)
		return
	}
	if r.URL.Path == vaultBootstrapRoute {
		s.handleVaultBootstrap(w, r)
		return
	}
	if r.URL.Path == vaultUnsealRoute {
		s.handleVaultUnseal(w, r)
		return
	}
	if r.URL.Path == vaultCompleteRoute {
		s.handleVaultComplete(w, r)
		return
	}
	if r.URL.Path == vaultKVRoute {
		s.handleVaultKV(w, r)
		return
	}
	if r.URL.Path == vaultSnapshotRoute {
		s.handleVaultSnapshot(w, r)
		return
	}
	if r.URL.Path == vaultRestoreStatusRoute || r.URL.Path == vaultRestoreVerifyRoute {
		s.handleVaultRestoreStatus(w, r)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	var request Request
	if err != nil || decode(data, &request) != nil || !request.valid() {
		fail(400, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	status, err := s.Backend.Reconcile(ctx, request)
	if err != nil || !status.valid() {
		fail(503, "runtime_unavailable")
		return
	}
	writeResponse(w, response{Protocol: Protocol, OperationID: request.OperationID, Status: &status})
}

func (s *Server) handleVaultRestore(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	id := r.Header.Get(vaultRestoreOperationHeader)
	previous := r.Header.Get(vaultPreviousRestoreHeader)
	if r.Header.Get("Content-Type") != "application/octet-stream" || !ValidVaultRestoreOperation(id, previous) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !s.restoreUpload.TryLock() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.restoreUpload.Unlock()
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, vault.MaxSnapshotBytes))
	defer clear(data)
	if err != nil || !vault.ValidSnapshot(data) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(vaultSetupResponseTimeout))
	status, err := s.vault.RestoreVault(r.Context(), id, previous, data)
	writeVaultRestoreStatus(w, status, err)
}

func (s *Server) handleVaultRestoreStatus(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 160))
	var request vaultRestoreRequest
	verify := r.URL.Path == vaultRestoreVerifyRoute
	if err != nil || decodeRecord(data, &request) != nil || request.Protocol != Protocol ||
		(verify && !operationID.MatchString(request.OperationID)) || (!verify && request.OperationID != "") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	status, err := s.vault.VaultRestoreStatus(r.Context(), request.OperationID)
	writeVaultRestoreStatus(w, status, err)
}

func writeVaultRestoreStatus(w http.ResponseWriter, status VaultRestoreStatus, err error) {
	if err != nil || !status.valid() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(vaultRestoreResult{Protocol: Protocol, Status: status})
}

func (s *Server) handleVaultSnapshot(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	var request vaultSnapshotRequest
	if err != nil || decodeRecord(data, &request) != nil || request.Protocol != Protocol {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	archive, err := s.vault.SnapshotVault(r.Context())
	defer clear(archive)
	if err != nil || len(archive) == 0 || len(archive) > vault.MaxSnapshotBytes {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(archive)
}

func (s *Server) handleVaultKV(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxVaultKVRequest))
	defer clear(data)
	var request VaultKVRequest
	if err != nil || decodeRecord(data, &request) != nil || !request.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	result, err := s.vault.VaultKV(r.Context(), request)
	defer clear(result.Data)
	response := vaultKVResponse{Protocol: Protocol}
	switch {
	case err == nil:
		response.Result = &result
	case errors.Is(err, ErrInput):
		response.Error = "invalid"
	case errors.Is(err, vault.ErrNotFound):
		response.Error = "not_found"
	case errors.Is(err, vault.ErrConflict):
		response.Error = "conflict"
	case errors.Is(err, ErrVaultRestorePending):
		response.Error = "restore_pending"
	case errors.Is(err, vault.ErrDenied):
		response.Error = "denied"
	default:
		response.Error = "uncertain"
	}
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) handleVaultComplete(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10240))
	defer clear(data)
	var request VaultCompleteRequest
	if err != nil || decodeFields(data, &request, vaultCompleteFields) != nil || !request.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(vaultSetupResponseTimeout))
	if s.vault.CompleteVaultSetup(r.Context(), request) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(vaultCompleteResponse{Protocol: Protocol, Configured: true})
}

func (s *Server) handleVaultBootstrap(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	var request VaultBootstrapRequest
	if err != nil || decodeFields(data, &request, vaultBootstrapFields) != nil || !request.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(vaultSetupResponseTimeout))
	envelope, err := s.vault.BootstrapVault(r.Context(), request)
	if err != nil || len(envelope) <= 48 || len(envelope) > maxVaultEnvelope {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(vaultBootstrapResponse{Protocol: Protocol, OperationID: request.OperationID, Envelope: envelope})
}

func (s *Server) handleVaultUnseal(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	defer clear(data)
	var request VaultUnsealRequest
	if err != nil || decodeFields(data, &request, vaultUnsealFields) != nil || !request.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.vault.UnsealVault(r.Context(), request) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(vaultUnsealResponse{Protocol: Protocol, Unsealed: true})
}

func (s *Server) handleCollection(w http.ResponseWriter, r *http.Request) {
	if s.collections == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Header.Get("Content-Type") != "application/gzip" || r.ContentLength < 10 || r.ContentLength > MaxCollectionArchive {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	checksum, err := s.collections.put(r.Context(), r.Body)
	switch {
	case errors.Is(err, ErrInput):
		w.WriteHeader(http.StatusBadRequest)
	case errors.Is(err, ErrCollectionCapacity):
		w.WriteHeader(http.StatusInsufficientStorage)
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		writeCollection(w, checksum)
	}
}

type peerListener struct {
	*net.UnixListener
	uid   uint32
	slots chan struct{}
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		connection, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if !peerUID(connection, l.uid) {
			_ = connection.Close()
			continue
		}
		select {
		case l.slots <- struct{}{}:
			return &peerConnection{Conn: connection, release: func() { <-l.slots }}, nil
		default:
			_ = connection.Close()
		}
	}
}

func peerUID(connection *net.UnixConn, wanted uint32) bool {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var credentials *unix.Ucred
	var credentialError error
	if raw.Control(func(fd uintptr) {
		credentials, credentialError = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}) != nil {
		return false
	}
	return credentialError == nil && credentials != nil && credentials.Uid == wanted
}

type peerConnection struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *peerConnection) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
