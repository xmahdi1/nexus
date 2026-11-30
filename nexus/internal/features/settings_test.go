package features_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/xmahdi1/nexus/internal/db"
	"github.com/xmahdi1/nexus/internal/features"
	"gorm.io/gorm"
)

func TestSettingsPreserveLegacyDefaultsAndPersistExplicitChoices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tools.db")
	database, err := db.Init(path)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	t.Cleanup(func() { connection.Close() })
	defaults := features.Values{features.GitHub: true, features.Vault: true}
	state, err := features.Read(database, defaults)
	if err != nil || state.Revision != 1 || !state.Tools[features.GitHub] || !state.Tools[features.Vault] || state.Tools[features.Ansible] {
		t.Fatal("legacy defaults changed", state, err)
	}
	if err := database.Transaction(func(tx *gorm.DB) error { return features.Update(tx, 1, features.Ansible, true, "fixture") }); err != nil {
		t.Fatal(err)
	}
	state, err = features.Read(database, defaults)
	if err != nil || state.Revision != 2 || !state.Tools[features.Ansible] || !state.Tools[features.GitHub] || !state.Tools[features.Jobs] || !state.Tools[features.Operations] {
		t.Fatal("activation or dependencies", state, err)
	}
	if err := database.Transaction(func(tx *gorm.DB) error { return features.Update(tx, 1, features.Vault, false, "fixture") }); !errors.Is(err, features.ErrConflict) {
		t.Fatal("stale update accepted", err)
	}
	if err := database.Transaction(func(tx *gorm.DB) error { return features.Update(tx, 2, features.Operations, false, "fixture") }); !errors.Is(err, features.ErrInput) {
		t.Fatal("internal engine toggle accepted", err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Init(path)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := reopened.DB()
	t.Cleanup(func() { second.Close() })
	state, err = features.Read(reopened, features.Values{})
	if err != nil || !state.Tools[features.Ansible] || state.Tools[features.GitHub] {
		t.Fatal("explicit choice did not survive restart, or legacy default was frozen", state, err)
	}
	if err := reopened.Transaction(func(tx *gorm.DB) error { return features.Update(tx, 2, features.Ansible, false, "fixture") }); err != nil {
		t.Fatal(err)
	}
	state, err = features.Read(reopened, defaults)
	if err != nil || state.Tools[features.Ansible] || !state.Tools[features.Jobs] || !state.Tools[features.Operations] {
		t.Fatal("disabling a tool disabled recovery engines", state, err)
	}
}

func TestSettingsFailClosedOnCorruptOrUnavailableState(t *testing.T) {
	database, err := db.Init(filepath.Join(t.TempDir(), "tools.db"))
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	t.Cleanup(func() { connection.Close() })
	for _, corrupt := range []string{"null", "{", `{"ansible":"true"}`, `{"ansible":null}`, `{"unrecognized":true}`} {
		if err := database.Exec("UPDATE tool_settings SET overrides=? WHERE id=1", corrupt).Error; err != nil {
			t.Fatal(err)
		}
		if features.Enabled(database, features.Ansible, true) {
			t.Fatal("corrupt settings enabled a tool")
		}
		if _, err := features.Read(database, features.Values{features.Ansible: true}); err == nil {
			t.Fatal("corrupt settings read succeeded")
		}
		if err := features.Initialize(database); err == nil {
			t.Fatal("initialization replaced corrupt settings")
		}
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	if features.Enabled(database, features.Ansible, true) || features.Enabled(nil, features.Ansible, true) {
		t.Fatal("unavailable state enabled a tool")
	}
}

func TestInitializeKeepsSavedChoicesAndDisablesUnconfiguredTools(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tools.db")
	database, err := db.Init(path)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	t.Cleanup(func() { connection.Close() })
	if err := database.Transaction(func(tx *gorm.DB) error {
		if err := features.Update(tx, 1, features.Vault, true, "owner"); err != nil {
			return err
		}
		return features.Update(tx, 2, features.Inventory, false, "owner")
	}); err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	state, err := features.Read(database, features.Values{features.Inventory: true, features.Ansible: true})
	if err != nil || state.Revision != 4 || !state.Tools[features.Vault] || !state.Tools[features.Jobs] || !state.Tools[features.Operations] || state.Tools[features.Inventory] || state.Tools[features.Ansible] || state.Tools[features.GitHub] || state.Tools[features.Backups] {
		t.Fatal("saved choices changed or an unconfigured tool enabled", state, err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Init(path)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := reopened.DB()
	t.Cleanup(func() { second.Close() })
	if err := features.Initialize(reopened); err != nil {
		t.Fatal(err)
	}
	after, err := features.Read(reopened, nil)
	if err != nil || after.Revision != state.Revision {
		t.Fatal("restart rewrote choices", after, err)
	}
	for key, value := range state.Tools {
		if after.Tools[key] != value {
			t.Fatal("restart changed a saved toggle", key)
		}
	}
}

func TestInitializeFreshToolsStayOffAndCanBeToggled(t *testing.T) {
	database, err := db.Init(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	t.Cleanup(func() { connection.Close() })
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	state, err := features.Read(database, features.Values{features.Vault: true})
	if err != nil || len(state.Tools) != 7 {
		t.Fatal(state, err)
	}
	for key, enabled := range state.Tools {
		if enabled {
			t.Fatal("fresh module enabled without Settings", key)
		}
	}
	if err := database.Transaction(func(tx *gorm.DB) error { return features.Update(tx, state.Revision, features.Ansible, true, "owner") }); err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(database); err != nil {
		t.Fatal(err)
	}
	if !features.Enabled(database, features.Ansible, false) || !features.Enabled(database, features.Operations, false) || features.Enabled(database, features.GitHub, true) {
		t.Fatal("saved toggles or internal execution support changed")
	}
	if err := features.Initialize(nil); err == nil {
		t.Fatal("unavailable settings initialized")
	}
}
