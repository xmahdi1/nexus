package main

import (
	"os"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/config"
	"github.com/xmahdi1/nexus/internal/db"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/identity"
	"gorm.io/gorm"
)

// initializeOwner is authorized by local OS access, before any listener starts.
// Exclusive file creation keeps this path separate from upgrades and recovery.
func initializeOwner(envPath, dbPath string, data []byte, hash string, key []byte, username string) (resultErr error) {
	env, err := os.OpenFile(envPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer env.Close()
	defer func() {
		if resultErr != nil {
			os.Remove(envPath)
		}
	}()
	file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	file.Close()
	defer func() {
		if resultErr != nil {
			for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
				os.Remove(dbPath + suffix)
			}
		}
	}()
	database, err := db.Init(dbPath, key)
	if err != nil {
		return err
	}
	connection, err := database.DB()
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := database.Transaction(func(tx *gorm.DB) error {
		if _, err := identity.BootstrapOwner(tx, identity.BootstrapOptions{Username: username, PasswordHash: hash}); err != nil {
			return err
		}
		if err := auth.ActivateOwner(tx, &config.Config{PasswordHash: hash, EncryptionKey: key}, username); err != nil {
			return err
		}
		return features.Initialize(tx)
	}); err != nil {
		return err
	}
	if _, err := env.Write(data); err != nil {
		return err
	}
	return env.Sync()
}
