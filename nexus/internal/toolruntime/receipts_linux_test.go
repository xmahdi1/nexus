package toolruntime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReceiptsSurviveRestartAndRejectAnotherWriterOrInstallation(t *testing.T) {
	path, installation := t.TempDir(), nonce(t)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openReceiptStore(path, installation, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if second, err := openReceiptStore(path, installation, uint32(os.Geteuid())); err == nil {
		second.close()
		t.Fatal("two helpers obtained the same installation state")
	}
	id := nonce(t)
	if err := store.write("job-"+id+".json", map[string]string{"invocation": "preserved"}); err != nil {
		t.Fatal(err)
	}
	if err := store.write(vaultBootstrapFile, vaultBootstrapRecord{Installation: installation, Operation: nonce(t)}); err != nil {
		t.Fatal(err)
	}
	store.close()
	if other, err := openReceiptStore(path, nonce(t), uint32(os.Geteuid())); err == nil {
		other.close()
		t.Fatal("a different installation adopted private receipts")
	}
	store, err = openReceiptStore(path, installation, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	data, err := store.read("job-" + id + ".json")
	if err != nil || string(data) != `{"invocation":"preserved"}` {
		t.Fatal("durable identity was lost", err)
	}
	for _, name := range []string{"lock", "installation.json", vaultBootstrapFile, "job-" + id + ".json"} {
		info, err := os.Lstat(filepath.Join(path, name))
		if err != nil || !store.privateFile(info) {
			t.Fatal("state file is not private", name, err)
		}
	}
	// An interrupted replacement must preserve the preceding complete receipt.
	pending := filepath.Join(path, ".pending-"+nonce(t))
	if err := os.WriteFile(pending, []byte(`{"partial":`), 0600); err != nil {
		t.Fatal(err)
	}
	ids, err := store.jobs()
	if err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatal("atomic-write recovery lost a reservation", ids, err)
	}
	if _, err := os.Lstat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("owned partial metadata was not reclaimed")
	}
	if err := store.removeJob(id); err != nil {
		t.Fatal(err)
	}
	if _, err := store.read("job-" + id + ".json"); !errors.Is(err, errMissing) {
		t.Fatal("explicit receipt removal failed", err)
	}
}

func TestReceiptFilesystemRejectsTraversalLinksUnsafeModesAndOversize(t *testing.T) {
	path, installation := t.TempDir(), nonce(t)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	if store, err := openReceiptStore(path, installation, uid+1); err == nil {
		store.close()
		t.Fatal("wrong owner adopted the state directory")
	}
	store, err := openReceiptStore(path, installation, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	for _, name := range []string{"../outside", "tools.json/../outside", "/tmp/outside", "job-../outside.json", "job-other.json", "lock"} {
		if err := store.write(name, map[string]string{"state": "changed"}); !errors.Is(err, ErrInput) {
			t.Fatal("unsafe write path accepted", name, err)
		}
		if _, err := store.read(name); !errors.Is(err, ErrInput) {
			t.Fatal("unsafe read path accepted", name, err)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"symlink", "hardlink", "fifo", "writable", "oversized"} {
		id := nonce(t)
		name := "job-" + id + ".json"
		file := filepath.Join(path, name)
		switch kind {
		case "symlink":
			err = os.Symlink(outside, file)
		case "hardlink":
			err = os.Link(outside, file)
		case "fifo":
			err = unix.Mkfifo(file, 0600)
		case "writable":
			err = os.WriteFile(file, []byte("unsafe"), 0600)
			if err == nil {
				err = os.Chmod(file, 0666)
			}
		case "oversized":
			err = os.WriteFile(file, make([]byte, maxReceipt+1), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.read(name); !errors.Is(err, ErrUnavailable) {
			t.Fatal("unsafe receipt was read", kind, err)
		}
		if kind != "oversized" {
			if err := store.write(name, map[string]string{"state": "changed"}); !errors.Is(err, ErrUnavailable) {
				t.Fatal("unsafe receipt was overwritten", kind, err)
			}
			if err := store.removeJob(id); !errors.Is(err, ErrUnavailable) {
				t.Fatal("unsafe receipt was removed", kind, err)
			}
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "preserve" {
		t.Fatal("outside data changed", err)
	}
	if err := store.write("tools.json", strings.Repeat("x", maxReceipt)); !errors.Is(err, ErrInput) {
		t.Fatal("oversized metadata admitted", err)
	}
	if err := os.WriteFile(filepath.Join(path, "unrelated"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.jobs(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unexpected state was adopted", err)
	}
	if data, err := os.ReadFile(filepath.Join(path, "unrelated")); err != nil || string(data) != "preserve" {
		t.Fatal("unrelated data was removed", err)
	}
}
