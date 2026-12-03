package toolruntime

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectionCacheKeepsArtifactsPrivateAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cache, err := openCollectionCache(dir, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer cache.root.Close()
	var archive bytes.Buffer
	compressed := gzip.NewWriter(&archive)
	_, _ = compressed.Write([]byte("disposable collection fixture"))
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	checksum := fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	for range 2 {
		got, err := cache.put(t.Context(), bytes.NewReader(archive.Bytes()))
		if err != nil || got != checksum {
			t.Fatal("archive was not confirmed by its exact checksum", err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != checksum+".tar.gz" {
		t.Fatal("duplicate upload created extra files", err)
	}
	info, err := files[0].Info()
	if err != nil || info.Mode().Perm() != 0600 || info.Size() != int64(archive.Len()) {
		t.Fatal("archived input is not private or complete", err)
	}
	if _, err := cache.put(t.Context(), strings.NewReader("uncompressed fixture")); !errors.Is(err, ErrInput) {
		t.Fatal("accepted content without a gzip header", err)
	}
	stored := filepath.Join(dir, checksum+".tar.gz")
	if err := os.Remove(stored); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", stored); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.put(t.Context(), bytes.NewReader(archive.Bytes())); !errors.Is(err, ErrUnavailable) {
		t.Fatal("replaced or followed a symlink", err)
	}
}
