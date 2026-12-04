package toolruntime

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxReceipt = 256 * 1024

// receiptStore contains transport identity and numeric receipts, never private
// job input or the Nexus data key. The existing database remains the job ledger.
// One root-owned helper holds the directory lock for its whole lifetime.
type receiptStore struct {
	root *os.Root
	dir  *os.File
	lock *os.File
	uid  uint32
	mu   sync.Mutex
}

type receiptInstallation struct {
	Format       int    `json:"format"`
	Installation string `json:"installation"`
}

func openReceiptStore(path, installation string, uid uint32) (*receiptStore, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !operationID.MatchString(installation) {
		return nil, ErrInput
	}
	info, err := os.Lstat(path)
	if err != nil || !privateDirectory(info, uid) {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrUnavailable
	}
	s := &receiptStore{root: root, uid: uid}
	complete := false
	defer func() {
		if !complete {
			s.close()
		}
	}()
	s.dir, err = root.Open(".")
	if err != nil {
		return nil, ErrUnavailable
	}
	info, err = s.dir.Stat()
	if err != nil || !privateDirectory(info, uid) {
		return nil, ErrUnavailable
	}
	s.lock, err = root.OpenFile("lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrUnavailable
	}
	info, err = s.lock.Stat()
	if err != nil || !s.privateFile(info) || unix.Flock(int(s.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrUnavailable
	}
	data, err := s.read("installation.json")
	if errors.Is(err, errMissing) {
		entries, readErr := s.dir.ReadDir(2)
		if readErr != nil && readErr != io.EOF {
			return nil, ErrUnavailable
		}
		if len(entries) != 1 || entries[0].Name() != "lock" {
			return nil, ErrUnavailable
		}
		if err := s.write("installation.json", receiptInstallation{Format: 1, Installation: installation}); err != nil {
			return nil, err
		}
	} else {
		var identity receiptInstallation
		if err != nil || decodeFields(data, &identity, map[string]bool{"format": true, "installation": true}) != nil || identity.Format != 1 || identity.Installation != installation {
			return nil, ErrUnavailable
		}
	}
	complete = true
	return s, nil
}

func privateDirectory(info os.FileInfo, uid uint32) bool {
	if info == nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid
}

func (s *receiptStore) privateFile(info os.FileInfo) bool {
	return privateFileOwnedBy(info, s.uid)
}

func privateFileOwnedBy(info os.FileInfo, uid uint32) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid && stat.Nlink == 1
}

func recordName(name string) bool {
	return name == "installation.json" || name == "tools.json" || name == vaultBootstrapFile || name == vaultRestoreFile ||
		(strings.HasPrefix(name, "job-") && strings.HasSuffix(name, ".json") && operationID.MatchString(strings.TrimSuffix(strings.TrimPrefix(name, "job-"), ".json")))
}

func (s *receiptStore) read(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !recordName(name) {
		return nil, ErrInput
	}
	file, err := s.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errMissing
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !s.privateFile(info) || info.Size() > maxReceipt {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxReceipt+1))
	if err != nil || len(data) > maxReceipt {
		clear(data)
		return nil, ErrUnavailable
	}
	return data, nil
}

func (s *receiptStore) write(name string, value any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !recordName(name) {
		return ErrInput
	}
	if info, err := s.root.Lstat(name); (err != nil && !errors.Is(err, os.ErrNotExist)) || (err == nil && !s.privateFile(info)) {
		return ErrUnavailable
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxReceipt {
		return ErrInput
	}
	defer clear(data)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ErrUnavailable
	}
	pending := ".pending-" + hex.EncodeToString(nonce[:])
	file, err := s.root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrUnavailable
	}
	defer s.root.Remove(pending)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrUnavailable
	}
	if s.root.Rename(pending, name) != nil || s.dir.Sync() != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *receiptStore) removeJob(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !operationID.MatchString(id) {
		return ErrInput
	}
	name := "job-" + id + ".json"
	info, err := s.root.Lstat(name)
	if err != nil || !s.privateFile(info) || s.root.Remove(name) != nil || s.dir.Sync() != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *receiptStore) jobs() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	directory, err := s.root.Open(".")
	if err != nil {
		return nil, ErrUnavailable
	}
	defer directory.Close()
	entries, err := directory.ReadDir(2049)
	if (err != nil && err != io.EOF) || len(entries) > 2048 {
		return nil, ErrUnavailable
	}
	ids := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "job-") && recordName(name) {
			ids = append(ids, strings.TrimSuffix(strings.TrimPrefix(name, "job-"), ".json"))
		} else if strings.HasPrefix(name, ".pending-") && operationID.MatchString(strings.TrimPrefix(name, ".pending-")) {
			info, err := s.root.Lstat(name)
			if err != nil || !s.privateFile(info) || info.Size() > maxReceipt || s.root.Remove(name) != nil || s.dir.Sync() != nil {
				return nil, ErrUnavailable
			}
		} else if recordName(name) {
			info, err := s.root.Lstat(name)
			if err != nil || !s.privateFile(info) || info.Size() > maxReceipt {
				return nil, ErrUnavailable
			}
		} else if name != "lock" {
			// Only private, typed atomic-write leftovers are reclaimable.
			// Keep any other entry for inspection instead of adopting it.
			return nil, ErrUnavailable
		}
	}
	return ids, nil
}

func (s *receiptStore) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock != nil {
		_ = s.lock.Close()
	}
	if s.dir != nil {
		_ = s.dir.Close()
	}
	if s.root != nil {
		_ = s.root.Close()
	}
}
