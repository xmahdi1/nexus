package vault

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// ServeWorkloadBridge provides a Vault-compatible loopback address for a
// workload. The SSH socket is fixed by the installation's connection ID. TLS
// still runs from the workload to Nexus, through this byte stream.
func ServeWorkloadBridge(ctx context.Context, id string, port int) error {
	socket := WorkloadSocket(id)
	if socket == "" || port < 1024 || port > 65535 {
		return errors.New("invalid Vault connector ID or port")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return errors.New("the Vault connector loopback port is unavailable")
	}
	defer listener.Close()
	return serveWorkloadBridge(ctx, listener, socket)
}

func serveWorkloadBridge(ctx context.Context, listener *net.TCPListener, socket string) error {
	ctx, cancel := context.WithCancel(ctx)
	var relays sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer func() {
		cancel()
		stop()
		relays.Wait()
	}()
	slots := make(chan struct{}, 8)
	for {
		connection, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("the Vault connector listener closed")
		}
		select {
		case slots <- struct{}{}:
			relays.Go(func() {
				defer func() { <-slots }()
				bridgeWorkloadConnection(ctx, connection, socket)
			})
		default:
			_ = connection.Close()
		}
	}
}

func bridgeWorkloadConnection(parent context.Context, client *net.TCPConn, socket string) {
	defer client.Close()
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	upstream, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, client)
		_ = upstream.(*net.UnixConn).CloseWrite()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.CloseWrite()
	<-done
}
