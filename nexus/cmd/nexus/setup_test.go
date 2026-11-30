package main

import (
	"bytes"
	"encoding/base64"
	"golang.org/x/crypto/bcrypt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joho/godotenv"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/db"
)

func TestSetupPrivateFileNeverOverwritesOrPrintsKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	var output bytes.Buffer
	password := func(string) ([]byte, error) { return []byte("fixture password only"), nil }
	if err := runInitialSetup([]string{"--env-file", path}, password, &output); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(strings.TrimSpace(string(data)), "\n")
	hash := strings.Trim(strings.TrimPrefix(fields[0], "NEXUS_PASSWORD_HASH="), "'")
	key := strings.TrimPrefix(fields[1], "NEXUS_ENCRYPTION_KEY=")
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 || bcrypt.CompareHashAndPassword([]byte(hash), []byte("fixture password only")) != nil {
		t.Fatal("invalid initial credentials")
	}
	if strings.Contains(output.String(), key) || strings.Contains(output.String(), hash) {
		t.Fatal("printed credentials in file mode")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("configuration is not private")
	}
	if err := runInitialSetup([]string{"--env-file", path}, func(string) ([]byte, error) { t.Fatal("overwrite prompted for password"); return nil, nil }, &output); err == nil {
		t.Fatal("existing configuration overwritten")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(after, data) {
		t.Fatal("existing configuration changed")
	}
}

func TestNamedOwnerSetupIsFreshOnlyAndReadyForLogin(t *testing.T) {
	directory := t.TempDir()
	path, databasePath := filepath.Join(directory, ".env"), filepath.Join(directory, "nexus.db")
	var output bytes.Buffer
	password := "A private fixture password"
	args := []string{"--env-file", path, "--owner", "owner", "--db", databasePath}
	if err := runInitialSetup(args, func(string) ([]byte, error) { return []byte(password), nil }, &output); err != nil {
		t.Fatal(err)
	}
	values, err := godotenv.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(values["NEXUS_ENCRYPTION_KEY"])
	cfg := &config.Config{PasswordHash: values["NEXUS_PASSWORD_HASH"], EncryptionKey: key}
	database, err := db.Init(databasePath, key)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	defer connection.Close()
	sessions := auth.NewService(database, cfg)
	login, err := sessions.Login("owner", password, "fixture", "127.0.0.1")
	if err != nil || login.Token == "" {
		t.Fatal("named owner cannot sign in", err)
	}
	access, err := sessions.Authenticate(login.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !authorization.New(database).Check(access.User.ID, "settings.manage", "") {
		t.Fatal("owner lacks explicit administrator grants")
	}
	if _, err := sessions.Login("", password, "fixture", "127.0.0.1"); err == nil {
		t.Fatal("legacy login still active")
	}
	for _, value := range []string{password, values["NEXUS_PASSWORD_HASH"], values["NEXUS_ENCRYPTION_KEY"]} {
		if strings.Contains(output.String(), value) {
			t.Fatal("setup output leaked credentials")
		}
	}
	before, _ := os.ReadFile(path)
	if err := runInitialSetup(args, func(string) ([]byte, error) {
		t.Fatal("existing installation prompted for new credentials")
		return nil, nil
	}, &output); err == nil {
		t.Fatal("existing setup accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("existing configuration changed")
	}
}

func TestNamedOwnerSetupRejectsExistingDatabaseAndCleansFailedPair(t *testing.T) {
	root := t.TempDir()
	path, database := filepath.Join(root, ".env"), filepath.Join(root, "existing.db")
	if err := os.WriteFile(database, []byte("existing fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runInitialSetup([]string{"--env-file", path, "--owner", "owner", "--db", database}, func(string) ([]byte, error) { t.Fatal("existing database reached password prompt"); return nil, nil }, &out); err == nil {
		t.Fatal("existing database accepted")
	}
	data, _ := os.ReadFile(database)
	if string(data) != "existing fixture" {
		t.Fatal("existing database changed")
	}
	if err := initializeOwner(path, filepath.Join(root, "missing", "new.db"), []byte("private fixture"), "unused", nil, "owner"); err == nil {
		t.Fatal("missing directory accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed setup left a configuration file")
	}
	failedDB := filepath.Join(root, "failed.db")
	if err := initializeOwner(path, failedDB, []byte("private fixture"), "invalid hash", nil, "owner"); err == nil {
		t.Fatal("invalid owner hash accepted")
	}
	for _, file := range []string{path, failedDB, failedDB + "-wal", failedDB + "-shm"} {
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			t.Fatal("failed transaction left partial installation", file)
		}
	}
}
