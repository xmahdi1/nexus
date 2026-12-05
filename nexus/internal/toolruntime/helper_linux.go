package toolruntime

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	helperConfig = "/etc/nexus-runtime/installation.json"
	helperState  = "/var/lib/nexus-runtime"
	helperSocket = "/run/nexus-runtime/control.sock"
)

// LocalClient loads the same installer-owned configuration from the API
// container. A missing installation mount means no helper was provisioned.
func LocalClient() (*Client, Installation, error) {
	if _, err := os.Lstat(helperConfig); errors.Is(err, os.ErrNotExist) {
		return nil, Installation{}, nil
	} else if err != nil {
		return nil, Installation{}, ErrUnavailable
	}
	cfg, err := readHelperConfig(helperConfig, 0)
	if err != nil {
		return nil, Installation{}, err
	}
	if uint32(os.Geteuid()) != cfg.APIUID || uint32(os.Getegid()) != cfg.APIGID {
		return nil, Installation{}, ErrUnsupported
	}
	client, err := NewClient(helperSocket, 0)
	return client, cfg, err
}

// ServeHelper runs the separate privileged process. Its three mount paths
// are installation contracts and cannot be changed through the API.
func ServeHelper(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return ErrUnsupported
	}
	cfg, err := readHelperConfig(helperConfig, 0)
	if err != nil {
		return err
	}
	runtime, err := OpenDockerRuntime(ctx, cfg, helperState)
	if err != nil {
		return err
	}
	defer runtime.Close()

	listener, err := listenHelper(ctx, helperSocket, 0, cfg.APIGID)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := Server{APIUID: cfg.APIUID, ToolsImage: cfg.ToolsImage, Backend: runtime, Jobs: runtime}
	if cfg.VaultDir != "" {
		server.vault = runtime
	}
	if cfg.CollectionsDir != "" {
		cache, err := openCollectionCache(collectionCachePath, 0)
		if err != nil {
			return err
		}
		defer cache.root.Close()
		server.collections = cache
	}
	return server.Serve(ctx, listener)
}

func readHelperConfig(path string, owner uint32) (Installation, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return Installation{}, ErrUnavailable
	}
	defer file.Close()

	var info unix.Stat_t
	if unix.Fstat(int(file.Fd()), &info) != nil || info.Uid != owner ||
		info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0022 != 0 ||
		info.Nlink != 1 || info.Size > 4096 {
		return Installation{}, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return Installation{}, ErrUnavailable
	}
	return ReadInstallation(data)
}

func listenHelper(ctx context.Context, path string, owner, group uint32) (*net.UnixListener, error) {
	if len(path) > 107 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInput
	}
	var directory unix.Stat_t
	if unix.Lstat(filepath.Dir(path), &directory) != nil ||
		directory.Mode&unix.S_IFMT != unix.S_IFDIR || directory.Mode&0777 != 0750 ||
		directory.Uid != owner || directory.Gid != group {
		return nil, ErrUnavailable
	}

	var previous unix.Stat_t
	switch err := unix.Lstat(path, &previous); {
	case err == nil:
		if previous.Mode&unix.S_IFMT != unix.S_IFSOCK || previous.Uid != owner {
			return nil, ErrUnavailable
		}
		connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", path)
		if err == nil {
			_ = connection.Close()
			return nil, ErrUnavailable
		}
		if !errors.Is(err, unix.ECONNREFUSED) || os.Remove(path) != nil {
			return nil, ErrUnavailable
		}
	case !errors.Is(err, unix.ENOENT):
		return nil, ErrUnavailable
	}

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, ErrUnavailable
	}
	if os.Chown(path, int(owner), int(group)) != nil || os.Chmod(path, 0660) != nil {
		_ = listener.Close()
		return nil, ErrUnavailable
	}
	return listener, nil
}
