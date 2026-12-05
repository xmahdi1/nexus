package db

// SchemaVersion is the schema applied by this build.
func SchemaVersion() int {
	return schemaMigrations[len(schemaMigrations)-1].Version
}
