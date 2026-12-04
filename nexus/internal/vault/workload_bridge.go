package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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

// ProbeComposeWorkload checks the exact TLS files and loopback address that the
// selected container will use. Its only output is a success or failure.
func ProbeComposeWorkload(ctx context.Context, port int, path string) error {
	if port < 1024 || port > 65535 || !safeKVPath(path, false) {
		return errors.New("invalid Vault connector probe")
	}
	const directory = "/run/nexus-vault-client"
	trust, err := os.ReadFile(directory + "/trust.pem")
	if err != nil {
		return errors.New("workload trust is unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		return errors.New("workload trust is invalid")
	}
	identity, err := tls.LoadX509KeyPair(directory+"/client.pem", directory+"/client-key.pem")
	if err != nil {
		return errors.New("workload identity is unavailable")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("https://127.0.0.1:%d/v1/%s/data/%s", port, ManagedSecretMount, path), nil)
	if err != nil {
		return errors.New("invalid Vault connector probe")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("workload TLS check failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("workload Vault access check failed")
	}
	return nil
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
