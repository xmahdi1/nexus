// Package features stores and resolves persistent tool choices.
package features

import (
	"encoding/json"
	"errors"
	"time"

	"gorm.io/gorm"
)

const (
	Ansible    = "ansible"
	GitHub     = "github"
	Backups    = "backups"
	Vault      = "vault"
	Inventory  = "inventory"
	Jobs       = "jobSupervision"
	Operations = "operationSupervision"
)

var ErrInput = errors.New("invalid tool setting")
var ErrConflict = errors.New("tool settings changed")

var toolKeys = [...]string{Ansible, GitHub, Backups, Vault, Inventory, Jobs, Operations}

type Values map[string]bool

type State struct {
	Revision int    `json:"revision"`
	Tools    Values `json:"tools"`
}

type row struct {
	ID        int
	Revision  int
	Overrides string
	UpdatedBy string
	UpdatedAt time.Time
}

func (row) TableName() string { return "tool_settings" }

func validKey(key string) bool {
	switch key {
	case Ansible, GitHub, Backups, Vault, Inventory, Jobs, Operations:
		return true
	default:
		return false
	}
}

func load(db *gorm.DB) (row, Values, error) {
	if db == nil {
		return row{}, nil, ErrInput
	}
	var saved row
	if err := db.Take(&saved, "id=1").Error; err != nil {
		return row{}, nil, err
	}
	var parsed map[string]*bool
	if saved.Revision < 1 || len(saved.Overrides) > 4096 || json.Unmarshal([]byte(saved.Overrides), &parsed) != nil || parsed == nil {
		return row{}, nil, ErrInput
	}
	overrides := Values{}
	for key, value := range parsed {
		if !validKey(key) || value == nil {
			return row{}, nil, ErrInput
		}
		overrides[key] = *value
	}
	return saved, overrides, nil
}

// Initialize fills previously missing choices before the listener or workers
// start. Existing choices always win; a fully initialized row is never rewritten.
// Tools without a saved choice start disabled.
func Initialize(db *gorm.DB) error {
	if db == nil {
		return ErrInput
	}
	return db.Transaction(func(tx *gorm.DB) error {
		saved, values, err := load(tx)
		if err != nil {
			return err
		}
		changed := false
		for _, key := range toolKeys {
			if _, exists := values[key]; !exists {
				values[key] = false
				changed = true
			}
		}
		if !changed {
			return nil
		}
		payload, err := json.Marshal(values)
		if err != nil {
			return err
		}
		result := tx.Model(&row{}).Where("id=1 AND revision=?", saved.Revision).Updates(map[string]any{
			"revision": saved.Revision + 1, "overrides": string(payload), "updated_at": time.Now().UTC(),
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrConflict
		}
		return nil
	})
}

// Enabled deliberately fails closed on read errors. Startup materializes every
// choice; fallbacks support callers constructing services before initialization.
func Enabled(db *gorm.DB, key string, fallback bool) bool {
	if !validKey(key) {
		return false
	}
	_, values, err := load(db)
	if err != nil {
		return false
	}
	if value, exists := values[key]; exists {
		return value
	}
	return fallback
}

func Read(db *gorm.DB, defaults Values) (State, error) {
	saved, values, err := load(db)
	if err != nil {
		return State{}, err
	}
	resolved := Values{}
	for _, key := range toolKeys {
		value, exists := values[key]
		if !exists {
			value = defaults[key]
		}
		resolved[key] = value
	}
	return State{Revision: saved.Revision, Tools: resolved}, nil
}

// Update must run inside the caller's authorization/audit transaction. Only
// module choices are writable; enabling a module supplies its execution engines.
// Turning a tool off preserves those engines, stored policies and recovery data.
func Update(tx *gorm.DB, expected int, key string, enabled bool, actor string) error {
	if !validKey(key) || key == Jobs || key == Operations || expected < 1 {
		return ErrInput
	}
	saved, values, err := load(tx)
	if err != nil {
		return err
	}
	if expected != saved.Revision {
		return ErrConflict
	}
	values[key] = enabled
	if enabled && key != Inventory {
		values[Jobs], values[Operations] = true, true
	}
	payload, err := json.Marshal(values)
	if err != nil {
		return err
	}
	result := tx.Model(&row{}).Where("id=1 AND revision=?", expected).Updates(map[string]any{
		"revision": expected + 1, "overrides": string(payload), "updated_by": actor, "updated_at": time.Now().UTC(),
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrConflict
	}
	return nil
}
