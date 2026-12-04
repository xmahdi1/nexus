package vault

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"

	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
)

var workloadID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// WorkloadSocket is the dedicated Unix socket on the registered SSH target.
// Its parent is prepared for the selected workload by the installation flow.
func WorkloadSocket(id string) string {
	if !workloadID.MatchString(id) {
		return ""
	}
	return "/run/nexus-vault/" + id + "/vault.sock"
}

// ServeWorkload connects only to the registered host and publishes one Unix
// socket on that host. Closing the grant context closes the dedicated SSH link.
func ServeWorkload(ctx context.Context, cfg nexusssh.ServerConfig, fingerprint, id string, identity tls.Certificate, load WorkloadAccess, read WorkloadSecret, opened func()) error {
	return serveWorkload(ctx, cfg, fingerprint, WorkloadSocket(id), identity, load, read, opened)
}

func ServeComposeWorkload(ctx context.Context, cfg nexusssh.ServerConfig, fingerprint, id string, identity tls.Certificate, load WorkloadAccess, read WorkloadSecret, opened func()) error {
	var path string
	if workloadID.MatchString(id) {
		path = "/var/lib/nexus-vault/" + id + "/forward/vault.sock"
	}
	return serveWorkload(ctx, cfg, fingerprint, path, identity, load, read, opened)
}

func serveWorkload(ctx context.Context, cfg nexusssh.ServerConfig, fingerprint, path string, identity tls.Certificate, load WorkloadAccess, read WorkloadSecret, opened func()) error {
	if path == "" {
		return errors.New("invalid Vault workload connection")
	}
	server, err := NewWorkloadServer(identity, load, read)
	if err != nil {
		return err
	}
	transport, err := nexusssh.DialPinned(ctx, cfg, fingerprint)
	if err != nil {
		return errors.New("Vault connector SSH verification failed")
	}
	defer transport.Close()
	stop := context.AfterFunc(ctx, func() { _ = transport.Close() })
	defer stop()
	// The SSH forwarding request has no context parameter. An expired request
	// closes only this connection, which also removes its remote listener.
	openTimeout := time.AfterFunc(5*time.Second, func() { _ = transport.Close() })
	listener, err := transport.ListenUnix(path)
	openTimeout.Stop()
	if err != nil {
		return errors.New("Vault connector could not open the private SSH socket")
	}
	defer listener.Close()
	stopServer := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stopServer()
	if opened != nil {
		opened()
	}
	err = server.ServeTLS(workloadListener{Listener: listener, slots: make(chan struct{}, 4)}, "", "")
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return errors.New("Vault connector SSH socket closed")
}

type workloadListener struct {
	net.Listener
	slots chan struct{}
}

func (l workloadListener) Accept() (net.Conn, error) {
	for {
		connection, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			peer := &workloadPeer{Conn: connection, slots: l.slots, done: make(chan struct{})}
			go peer.expire()
			return peer, nil
		default:
			_ = connection.Close()
		}
	}
}

type workloadPeer struct {
	net.Conn
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (p *workloadPeer) expire() {
	// SSH channels do not implement connection deadlines. Bound the total
	// lifetime even when a peer never sends a TLS handshake or HTTP headers.
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
		_ = p.Close()
	case <-p.done:
	}
}

func (p *workloadPeer) Close() error {
	p.once.Do(func() {
		close(p.done)
		_ = p.Conn.Close()
		<-p.slots
	})
	return nil
}
