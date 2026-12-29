package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// SchemaVersion is the current database schema version (compatible with NoseyParker v70).
const SchemaVersion = 70

// CreateSchema creates the database schema if it doesn't exist.
// This matches NoseyParker's schema v70 for compatibility.
func CreateSchema(db *sql.DB) error {
	// Create schema_version table
	if err := createSchemaVersionTable(db); err != nil {
		return fmt.Errorf("creating schema_version table: %w", err)
	}

	// Create main tables
	if err := createBlobsTable(db); err != nil {
		return fmt.Errorf("creating blobs table: %w", err)
	}

	if err := createRulesTable(db); err != nil {
		return fmt.Errorf("creating rules table: %w", err)
	}

	if err := createMatchesTable(db); err != nil {
		return fmt.Errorf("creating matches table: %w", err)
	}

	if err := createFindingsTable(db); err != nil {
		return fmt.Errorf("creating findings table: %w", err)
	}

	if err := createProvenanceTable(db); err != nil {
		return fmt.Errorf("creating provenance table: %w", err)
	}

	if err := createBlobLocationsTable(db); err != nil {
		return fmt.Errorf("creating blob_locations table: %w", err)
	}

	if err := createAnnotationsTable(db); err != nil {
		return fmt.Errorf("creating annotations table: %w", err)
	}

	return nil
}

func createSchemaVersionTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_version (
			version INTEGER NOT NULL
		)
	`)
	if err != nil {
		return err
	}

	// Insert version if table is empty
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM schema_version").Scan(&count)
	if err != nil {
		return err
	}

	if count == 0 {
		_, err = db.Exec("INSERT INTO schema_version (version) VALUES (?)", SchemaVersion)
		return err
	}

	return nil
}

func createBlobsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS blobs (
			id TEXT PRIMARY KEY NOT NULL,
			size INTEGER NOT NULL
		)
	`)
	return err
}

func createRulesTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS rules (
			id TEXT PRIMARY KEY NOT NULL,
			name TEXT NOT NULL,
			pattern TEXT NOT NULL,
			structural_id TEXT NOT NULL
		)
	`)
	return err
}

func createMatchesTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS matches (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			blob_id TEXT NOT NULL REFERENCES blobs(id),
			rule_id TEXT NOT NULL REFERENCES rules(id),
			structural_id TEXT NOT NULL UNIQUE,
			offset_start INTEGER NOT NULL,
			offset_end INTEGER NOT NULL,
			snippet_before BLOB,
			snippet_matching BLOB,
			snippet_after BLOB,
			groups_json TEXT,
			validation_status TEXT,
			validation_confidence REAL,
			validation_message TEXT,
			validation_timestamp TEXT,
			validation_details_json TEXT,
			finding_id INTEGER,
			finding_structural_id TEXT,
			named_groups_json TEXT,
			start_line INTEGER,
			start_column INTEGER,
			end_line INTEGER,
			end_column INTEGER
		)
	`)
	if err != nil {
		return err
	}
	// Keep the legacy integer finding_id distinct from Titus's content ID.
	// Earlier datastores lack capture names, content IDs or validation details.
	for _, col := range []string{"finding_structural_id", "named_groups_json", "validation_details_json"} {
		_, err := db.Exec("ALTER TABLE matches ADD COLUMN " + col + " TEXT")
		if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return fmt.Errorf("adding matches.%s: %w", col, err)
		}
	}
	// GetMatches looks matches up by blob_id once per already-stored blob
	// on an --incremental rescan, so it must not scan the whole table.
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_matches_blob_id ON matches(blob_id)`)
	return err
}

func createFindingsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS findings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			structural_id TEXT NOT NULL UNIQUE,
			rule_id TEXT NOT NULL,
			groups_json TEXT,
			score_final INTEGER,
			score_base INTEGER,
			score_suggested_severity TEXT,
			score_applied_json TEXT
		)
	`)
	if err != nil {
		return err
	}

	// Migrate old datastores: add score and owner columns if missing.
	// ALTER TABLE ADD COLUMN errors (column already exists) are ignored,
	// following the same pattern as provenance table migration.
	for _, col := range []string{
		"score_final INTEGER",
		"score_base INTEGER",
		"score_suggested_severity TEXT",
		"score_applied_json TEXT",
		"owner_json TEXT",
		"resources_json TEXT",
	} {
		_, _ = db.Exec("ALTER TABLE findings ADD COLUMN " + col)
	}

	return nil
}

func createProvenanceTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS provenance (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			blob_id TEXT NOT NULL REFERENCES blobs(id),
			type TEXT NOT NULL,
			path TEXT,
			repo_path TEXT,
			commit_hash TEXT,
			author_name TEXT,
			author_email TEXT,
			author_timestamp TEXT,
			committer_name TEXT,
			committer_email TEXT,
			committer_timestamp TEXT,
			commit_message TEXT,
			locations_truncated INTEGER NOT NULL DEFAULT 0,
			UNIQUE(blob_id, type, path, repo_path, commit_hash)
		)
	`)
	if err != nil {
		return err
	}

	// Migrate old datastores: add commit metadata columns if missing.
	// ALTER TABLE ADD COLUMN is safe in SQLite — it's a no-op if the column exists
	// only in newer SQLite versions, so we ignore errors (column already exists).
	for _, col := range []string{
		"author_name TEXT",
		"author_email TEXT",
		"author_timestamp TEXT",
		"committer_name TEXT",
		"committer_email TEXT",
		"committer_timestamp TEXT",
		"commit_message TEXT",
	} {
		_, _ = db.Exec("ALTER TABLE provenance ADD COLUMN " + col)
	}
	if err := addLocationsTruncatedColumn(db); err != nil {
		return err
	}
	if err := addProvenanceHostColumn(db); err != nil {
		return err
	}

	// The UNIQUE index starts with blob_id, so it also serves lookups by
	// blob. Don't maintain a second index for that prefix on new stores.
	// Older stores can keep their existing idx_provenance_blob_id.
	return nil
}

// addLocationsTruncatedColumn adds provenance.locations_truncated to a
// datastore created before the column existed. Existing rows read 0 (false).
// Only SQLite's "duplicate column name" error, which means the column is
// already there, is ignored; any other error fails the schema setup.
func addLocationsTruncatedColumn(db *sql.DB) error {
	const alter = "ALTER TABLE provenance ADD COLUMN locations_truncated INTEGER NOT NULL DEFAULT 0"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding provenance.locations_truncated: %w", err)
	}
	return nil
}

// addProvenanceHostColumn adds provenance.host to a datastore created before
// the column existed. The column is nullable: NULL marks a row written before
// the host was recorded, and every new write binds a string (empty when no
// host was resolved). Only SQLite's "duplicate column name" error is ignored.
func addProvenanceHostColumn(db *sql.DB) error {
	const alter = "ALTER TABLE provenance ADD COLUMN host TEXT"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding provenance.host: %w", err)
	}
	return nil
}

// addBlobLocationsHostColumn adds blob_locations.host to a datastore whose
// table predates the column. Existing rows read as empty (no host recorded). The
// column is outside the UNIQUE key. Only SQLite's "duplicate column name"
// error is ignored.
func addBlobLocationsHostColumn(db *sql.DB) error {
	const alter = "ALTER TABLE blob_locations ADD COLUMN host TEXT NOT NULL DEFAULT ''"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding blob_locations.host: %w", err)
	}
	return nil
}

// createBlobLocationsTable adds the table of every location of a matched
// blob. It is additive and idempotent, so an older datastore gains it on its
// next open and SchemaVersion is unchanged. Every UNIQUE column is NOT NULL
// with an empty-string or 0 default, because SQLite treats NULLs as distinct and the key
// must be total for INSERT OR IGNORE to deduplicate.
func createBlobLocationsTable(db *sql.DB) error {
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS blob_locations (
			id            INTEGER PRIMARY KEY,
			blob_id       TEXT    NOT NULL REFERENCES blobs(id),
			kind          TEXT    NOT NULL,
			repository    TEXT    NOT NULL DEFAULT '',
			path          TEXT    NOT NULL,
			absolute_path TEXT    NOT NULL DEFAULT '',
			commit_hash   TEXT    NOT NULL DEFAULT '',
			commit_ts     INTEGER NOT NULL DEFAULT 0,
			working_tree  INTEGER NOT NULL DEFAULT 0,
			UNIQUE(blob_id, kind, repository, path, absolute_path, commit_hash, working_tree)
		)
	`); err != nil {
		return err
	}
	if err := addBlobLocationsHostColumn(db); err != nil {
		return err
	}
	// Older locations retain the empty root and use provenance for truncation.
	for _, column := range []string{
		"local_repo_root TEXT NOT NULL DEFAULT ''",
		"locations_truncated INTEGER NOT NULL DEFAULT 0",
	} {
		_, err := db.Exec("ALTER TABLE blob_locations ADD COLUMN " + column)
		if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return fmt.Errorf("adding blob location metadata: %w", err)
		}
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_blob_locations_blob_id ON blob_locations(blob_id)`)
	return err
}

func createAnnotationsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS annotations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_type TEXT NOT NULL,
			target_id TEXT NOT NULL,
			status TEXT,
			comment TEXT,
			updated_at TEXT NOT NULL,
			UNIQUE(target_type, target_id)
		)
	`)
	return err
}
