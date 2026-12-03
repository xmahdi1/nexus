package toolruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const collectionCachePath = "/var/lib/nexus-ansible/collections/artifacts"
const collectionCapacity = 128 << 20
const collectionLimit = 64

// Artifacts are opaque here. The worker verifies the pinned checksum and
// extracts only the approved collections as the unprivileged job account.
type collectionCache struct {
	root *os.Root
	uid  uint32
	mu   sync.Mutex
}

func openCollectionCache(path string, uid uint32) (*collectionCache, error) {
	info, err := os.Lstat(path)
	if err != nil || !privateDirectory(info, uid) {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrUnavailable
	}
	cache := &collectionCache{root: root, uid: uid}
	if info, err := root.Lstat(".upload"); err == nil {
		if !cache.privateArchive(info) || root.Remove(".upload") != nil {
			_ = root.Close()
			return nil, ErrUnavailable
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = root.Close()
		return nil, ErrUnavailable
	}
	return cache, nil
}

func (c *collectionCache) privateArchive(info os.FileInfo) bool {
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > MaxCollectionArchive {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == c.uid && stat.Nlink == 1
}

func (c *collectionCache) put(ctx context.Context, input io.Reader) (string, error) {
	if !c.mu.TryLock() {
		return "", ErrUnavailable
	}
	defer c.mu.Unlock()
	data, err := io.ReadAll(io.LimitReader(input, MaxCollectionArchive+1))
	defer clear(data)
	if err != nil || len(data) < 10 || len(data) > MaxCollectionArchive || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
		return "", ErrInput
	}
	sum := sha256.Sum256(data)
	checksum := hex.EncodeToString(sum[:])
	name := checksum + ".tar.gz"
	if info, err := c.root.Lstat(name); err == nil {
		if !c.privateArchive(info) || info.Size() != int64(len(data)) {
			return "", ErrUnavailable
		}
		existing, err := c.root.ReadFile(name)
		if err != nil || sha256.Sum256(existing) != sum {
			return "", ErrUnavailable
		}
		return checksum, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", ErrUnavailable
	}
	dir, err := c.root.Open(".")
	if err != nil {
		return "", ErrUnavailable
	}
	defer dir.Close()
	entries, err := dir.ReadDir(collectionLimit)
	if (err != nil && err != io.EOF) || len(entries) >= collectionLimit {
		return "", ErrCollectionCapacity
	}
	total := int64(len(data))
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".tar.gz")
		info, err := entry.Info()
		if !ok || !digest(id) || err != nil || !c.privateArchive(info) {
			return "", ErrUnavailable
		}
		total += info.Size()
	}
	if total > collectionCapacity {
		return "", ErrCollectionCapacity
	}
	if ctx.Err() != nil {
		return "", ErrUnavailable
	}
	file, err := c.root.OpenFile(".upload", os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return "", ErrUnavailable
	}
	defer c.root.Remove(".upload")
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || ctx.Err() != nil {
		return "", ErrUnavailable
	}
	if c.root.Rename(".upload", name) != nil || dir.Sync() != nil {
		return "", ErrUncertain
	}
	return checksum, nil
}
