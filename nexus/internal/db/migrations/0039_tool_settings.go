package migrations

import "gorm.io/gorm"

func ToolSettings(tx *gorm.DB) error {
	return tx.Exec(`CREATE TABLE tool_settings (
 id integer PRIMARY KEY CHECK(id=1),
 revision integer NOT NULL CHECK(revision>0),
 overrides text NOT NULL,
 updated_by text NOT NULL DEFAULT '',
 updated_at datetime NOT NULL
);
INSERT INTO tool_settings(id,revision,overrides,updated_at) VALUES(1,1,'{}',CURRENT_TIMESTAMP);`).Error
}
