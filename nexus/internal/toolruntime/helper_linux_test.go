package toolruntime

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelperSocketPreservesLiveListenersAndForeignFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	first, err := listenHelper(context.Background(), path, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0660 {
		t.Fatalf("socket permissions: %v, %v", info, err)
	}
	if second, err := listenHelper(context.Background(), path, uid, gid); err == nil {
		second.Close()
		t.Fatal("live socket was replaced")
	}
	connection, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal("existing socket stopped accepting connections", err)
	}
	connection.Close()
	first.SetUnlinkOnClose(false)
	first.Close()
	restarted, err := listenHelper(context.Background(), path, uid, gid)
	if err != nil {
		t.Fatal("stale socket could not be reclaimed", err)
	}
	restarted.Close()

	if err := os.WriteFile(path, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	if listener, err := listenHelper(context.Background(), path, uid, gid); err == nil {
		listener.Close()
		t.Fatal("unrelated file was replaced")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep me" {
		t.Fatal("unrelated file changed", err)
	}
}

func TestHelperRejectsUntrustedInstallationMounts(t *testing.T) {
	dir := t.TempDir()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if listener, err := listenHelper(context.Background(), filepath.Join(dir, "control.sock"), uid, gid); err == nil {
		listener.Close()
		t.Fatal("group-writable socket directory accepted")
	}
	cfg := Installation{
		Format: 1, ID: strings.Repeat("a", 32), APIUID: 1000, APIGID: 1000,
		ToolsImage: "sha256:" + strings.Repeat("b", 64),
		VaultImage: "sha256:" + strings.Repeat("c", 64),
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "installation.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if found, err := readHelperConfig(path, uid); err != nil || found != cfg {
		t.Fatal("valid configuration rejected", err)
	}
	symlink := filepath.Join(dir, "link")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := readHelperConfig(symlink, uid); err == nil {
		t.Fatal("symlink configuration accepted")
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := readHelperConfig(path, uid); err == nil {
		t.Fatal("group-writable configuration accepted")
	}
}
