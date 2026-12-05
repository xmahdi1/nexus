package models

import "time"

type ManagedVaultConnection struct {
	ID            string `gorm:"primaryKey"`
	ServerID      string
	WorkloadKind  string
	Workload      string
	Path          string
	HostKey       string `json:"-"`
	Port          int
	ClientPin     []byte `json:"-"`
	IdentityEnc   string `json:"-"`
	Revision      int
	State         string
	ExpiresAt     time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
	RevokedAt     *time.Time
	RemovedAt     *time.Time
	ComposeAppID  string
	ComposeTarget string `json:"-"`
}
