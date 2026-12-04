package models

import "time"

// ManagedVaultSetup retains a recovery recipient until the owner confirms
// custody. The helper holds the sealed kit separately from this private key.
type ManagedVaultSetup struct {
	ID          string `gorm:"primaryKey" json:"-"`
	OperationID string `json:"-"`
	OwnerID     string `json:"-"`
	PublicKey   []byte `json:"-"`
	KeyEnc      string `json:"-"`
	CreatedAt   time.Time
	ConfirmedAt *time.Time
}

func (ManagedVaultSetup) TableName() string { return "managed_vault_setup" }
