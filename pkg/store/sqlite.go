//go:build !wasm

package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
	sqlite "modernc.org/sqlite"
)

// dbLike abstracts *sql.DB and *sql.Tx so store methods work in both contexts.
type dbLike interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	Prepare(query string) (*sql.Stmt, error)
}

type SQLiteStore struct {
	db *sql.DB // root connection (nil for tx-scoped stores)
	e  dbLike  // active execer: db or tx

	blobInsert, provenanceInsert batchStatement
}

func init() {
	sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, dsn string) error {
		ctx := context.Background()
		if _, err := conn.ExecContext(ctx, "PRAGMA journal_mode=WAL", nil); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=5000", nil); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "PRAGMA synchronous=OFF", nil); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=ON", nil); err != nil {
			return err
		}
		return nil
	})
}

func NewSQLite(path string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := CreateSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("creating schema: %w", err)
	}
	return &SQLiteStore{db: db, e: db}, nil
}

const insertBlob = "INSERT OR IGNORE INTO blobs (id, size) VALUES (?, ?)"

// Each scan batch repeats the same two inserts for every blob. Prepare on
// first use; sql.Tx closes both statements on commit or rollback.
type batchStatement struct {
	once sync.Once
	stmt *sql.Stmt
	err  error
}

func (s *SQLiteStore) insert(b *batchStatement, query string, args ...any) error {
	if s.db != nil {
		_, err := s.e.Exec(query, args...)
		return err
	}
	b.once.Do(func() { b.stmt, b.err = s.e.Prepare(query) })
	if b.err != nil {
		return b.err
	}
	_, err := b.stmt.Exec(args...)
	return err
}

func (s *SQLiteStore) AddBlob(id types.BlobID, size int64) error {
	return s.insert(&s.blobInsert, insertBlob, id.Hex(), size)
}

func (s *SQLiteStore) AddRule(r *types.Rule) error {
	_, err := s.e.Exec("INSERT OR IGNORE INTO rules (id, name, pattern, structural_id) VALUES (?, ?, ?, ?)",
		r.ID, r.Name, r.Pattern, r.StructuralID)
	return err
}

func (s *SQLiteStore) BlobExists(id types.BlobID) (bool, error) {
	var count int
	err := s.e.QueryRow("SELECT COUNT(*) FROM blobs WHERE id = ?", id.Hex()).Scan(&count)
	return count > 0, err
}

// GitBlobState is one previously stored primary provenance key per text
// blob. A different key requires the usual upsert; it is never a cache miss
// for the text itself.
type GitBlobState struct {
	Size    int64
	Path    string
	Commit  string
	Matched bool
}

// GitBlobs snapshots one repository before enumeration starts. Do not hold
// rows open across scan callbacks: the workers share this single connection.
// Legacy NULL hosts must still go through AddProvenance to fill the host.
func (s *SQLiteStore) GitBlobs(ctx context.Context, repository string) (map[types.BlobID]GitBlobState, error) {
	rows, err := s.e.QueryContext(ctx, `
		SELECT b.id, b.size, p.path, p.commit_hash,
			EXISTS (SELECT 1 FROM matches m WHERE m.blob_id = b.id)
		FROM provenance p JOIN blobs b ON b.id = p.blob_id
		WHERE p.type = 'git' AND p.repo_path = ? AND p.host IS NOT NULL
			AND p.path IS NOT NULL AND p.commit_hash IS NOT NULL`, repository)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blobs := make(map[types.BlobID]GitBlobState)
	for rows.Next() {
		var id types.BlobID
		var state GitBlobState
		if err := rows.Scan(&id, &state.Size, &state.Path, &state.Commit, &state.Matched); err != nil {
			return nil, err
		}
		blobs[id] = state
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return blobs, nil
}

func (s *SQLiteStore) AddMatch(m *types.Match) error {
	groupsJSON, err := serializeGroups(m.Groups)
	if err != nil {
		return fmt.Errorf("serializing groups: %w", err)
	}
	var validationStatus, validationMessage, validationTimestamp, validationDetails sql.NullString
	var validationConfidence sql.NullFloat64
	if m.ValidationResult != nil {
		validationStatus = sql.NullString{String: string(m.ValidationResult.Status), Valid: true}
		validationConfidence = sql.NullFloat64{Float64: m.ValidationResult.Confidence, Valid: true}
		validationMessage = sql.NullString{String: m.ValidationResult.Message, Valid: true}
		validationTimestamp = sql.NullString{String: m.ValidationResult.ValidatedAt.Format(time.RFC3339), Valid: true}
		if len(m.ValidationResult.Details) != 0 {
			data, err := json.Marshal(m.ValidationResult.Details)
			if err != nil {
				return fmt.Errorf("serializing validation details: %w", err)
			}
			validationDetails = sql.NullString{String: string(data), Valid: true}
		}
	}

	// Extract line/column from m.Location.Source
	var startLine, startColumn, endLine, endColumn sql.NullInt64
	if m.Location.Source.Start.Line != 0 {
		startLine = sql.NullInt64{Int64: int64(m.Location.Source.Start.Line), Valid: true}
	}
	if m.Location.Source.Start.Column != 0 {
		startColumn = sql.NullInt64{Int64: int64(m.Location.Source.Start.Column), Valid: true}
	}
	if m.Location.Source.End.Line != 0 {
		endLine = sql.NullInt64{Int64: int64(m.Location.Source.End.Line), Valid: true}
	}
	if m.Location.Source.End.Column != 0 {
		endColumn = sql.NullInt64{Int64: int64(m.Location.Source.End.Column), Valid: true}
	}

	var namedGroups sql.NullString
	if m.NamedGroups != nil {
		data, err := json.Marshal(m.NamedGroups)
		if err != nil {
			return fmt.Errorf("serializing named groups: %w", err)
		}
		namedGroups = sql.NullString{String: string(data), Valid: true}
	}

	_, err = s.e.Exec(`INSERT OR IGNORE INTO matches (
		blob_id, rule_id, structural_id, offset_start, offset_end,
		snippet_before, snippet_matching, snippet_after, groups_json,
		validation_status, validation_confidence, validation_message, validation_timestamp, validation_details_json,
		finding_structural_id, named_groups_json, start_line, start_column, end_line, end_column
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.BlobID.Hex(), m.RuleID, m.StructuralID, m.Location.Offset.Start, m.Location.Offset.End,
		m.Snippet.Before, m.Snippet.Matching, m.Snippet.After, groupsJSON,
		validationStatus, validationConfidence, validationMessage, validationTimestamp, validationDetails,
		m.FindingID, namedGroups, startLine, startColumn, endLine, endColumn)
	return err
}

// HasMatches reports whether any match is stored for blobID. It reads one
// row through idx_matches_blob_id.
func (s *SQLiteStore) HasMatches(blobID types.BlobID) (bool, error) {
	var one int
	err := s.e.QueryRow("SELECT 1 FROM matches WHERE blob_id = ? LIMIT 1", blobID.Hex()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

const selectMatches = `SELECT m.blob_id, m.rule_id, r.name, m.structural_id, m.offset_start, m.offset_end,
	m.snippet_before, m.snippet_matching, m.snippet_after, m.groups_json,
	m.validation_status, m.validation_confidence, m.validation_message, m.validation_timestamp, m.validation_details_json,
	m.finding_structural_id, m.named_groups_json, m.start_line, m.start_column, m.end_line, m.end_column
	FROM matches m JOIN rules r ON m.rule_id = r.id`

func (s *SQLiteStore) GetMatches(blobID types.BlobID) ([]*types.Match, error) {
	rows, err := s.e.Query(selectMatches+" WHERE m.blob_id = ?", blobID.Hex())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanMatches(rows)
}

func (s *SQLiteStore) GetAllMatches() ([]*types.Match, error) {
	rows, err := s.e.Query(selectMatches)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanMatches(rows)
}

func (s *SQLiteStore) AddFinding(f *types.Finding) error {
	groupsJSON, err := serializeGroups(f.Groups)
	if err != nil {
		return fmt.Errorf("serializing groups: %w", err)
	}

	var scoreFinal, scoreBase sql.NullInt64
	var scoreSeverity, scoreApplied sql.NullString
	if f.Score != nil {
		scoreFinal = sql.NullInt64{Int64: int64(f.Score.Final), Valid: true}
		scoreBase = sql.NullInt64{Int64: int64(f.Score.Base), Valid: true}
		scoreSeverity = sql.NullString{String: f.Score.SuggestedSeverity, Valid: true}

		// Always marshal Applied (empty array if no modifiers fired).
		appliedJSON, err := json.Marshal(f.Score.Applied)
		if err != nil {
			return fmt.Errorf("marshaling score.applied: %w", err)
		}
		scoreApplied = sql.NullString{String: string(appliedJSON), Valid: true}
	}

	var ownerJSON sql.NullString
	if f.Owner != nil {
		oj, err := json.Marshal(f.Owner)
		if err != nil {
			return fmt.Errorf("marshaling owner: %w", err)
		}
		ownerJSON = sql.NullString{String: string(oj), Valid: true}
	}

	var resourcesJSON sql.NullString
	if len(f.Resources) > 0 {
		rj, err := json.Marshal(f.Resources)
		if err != nil {
			return fmt.Errorf("marshaling resources: %w", err)
		}
		resourcesJSON = sql.NullString{String: string(rj), Valid: true}
	}

	_, err = s.e.Exec(
		`INSERT OR IGNORE INTO findings (structural_id, rule_id, groups_json, score_final, score_base, score_suggested_severity, score_applied_json, owner_json, resources_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.RuleID, groupsJSON,
		scoreFinal, scoreBase, scoreSeverity, scoreApplied,
		ownerJSON, resourcesJSON,
	)
	return err
}

func (s *SQLiteStore) GetFindings() ([]*types.Finding, error) {
	rows, err := s.e.Query("SELECT structural_id, rule_id, groups_json, score_final, score_base, score_suggested_severity, score_applied_json, owner_json, resources_json FROM findings")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []*types.Finding
	for rows.Next() {
		var f types.Finding
		var groupsJSON, scoreSeverity, scoreApplied, ownerJSON, resourcesJSON sql.NullString
		var scoreFinal, scoreBase sql.NullInt64
		if err := rows.Scan(&f.ID, &f.RuleID, &groupsJSON, &scoreFinal, &scoreBase, &scoreSeverity, &scoreApplied, &ownerJSON, &resourcesJSON); err != nil {
			return nil, err
		}
		if groupsJSON.Valid {
			f.Groups, _ = deserializeGroups(groupsJSON.String)
		}
		if scoreFinal.Valid {
			sc := &types.Score{
				Final:             int(scoreFinal.Int64),
				Base:              int(scoreBase.Int64),
				SuggestedSeverity: scoreSeverity.String,
				Applied:           []types.ScoreModifier{},
			}
			if scoreApplied.Valid && scoreApplied.String != "" {
				_ = json.Unmarshal([]byte(scoreApplied.String), &sc.Applied)
				if sc.Applied == nil {
					sc.Applied = []types.ScoreModifier{}
				}
			}
			f.Score = sc
		}
		if ownerJSON.Valid && ownerJSON.String != "" {
			var owner types.OwnerInfo
			if json.Unmarshal([]byte(ownerJSON.String), &owner) == nil {
				f.Owner = &owner
			}
		}
		if resourcesJSON.Valid && resourcesJSON.String != "" {
			var resources []types.ResourceInfo
			if json.Unmarshal([]byte(resourcesJSON.String), &resources) == nil {
				f.Resources = resources
			}
		}
		result = append(result, &f)
	}
	if result == nil {
		return []*types.Finding{}, nil
	}
	return result, rows.Err()
}

func (s *SQLiteStore) FindingExists(structuralID string) (bool, error) {
	var count int
	err := s.e.QueryRow("SELECT COUNT(*) FROM findings WHERE structural_id = ?", structuralID).Scan(&count)
	return count > 0, err
}

const insertProvenance = `INSERT INTO provenance
	(blob_id, type, path, repo_path, commit_hash, author_name, author_email, author_timestamp, committer_name, committer_email, committer_timestamp, commit_message, locations_truncated, host)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(blob_id, type, path, repo_path, commit_hash)
	DO UPDATE SET host = excluded.host WHERE provenance.host IS NULL`

func (s *SQLiteStore) AddProvenance(blobID types.BlobID, prov types.Provenance) error {
	key, err := provenanceKeyOf(prov)
	if err != nil {
		return err
	}
	var authorName, authorEmail, authorTimestamp string
	var committerName, committerEmail, committerTimestamp string
	var commitMessage string
	var truncated bool
	var host string // non-NULL on every new write; '' when no host was resolved
	if p, ok := prov.(types.GitProvenance); ok {
		truncated = p.LocationsTruncated
		host = p.Host
	}
	if p, ok := prov.(types.GitProvenance); ok && p.Commit != nil {
		authorName = p.Commit.AuthorName
		authorEmail = p.Commit.AuthorEmail
		if !p.Commit.AuthorTimestamp.IsZero() {
			authorTimestamp = p.Commit.AuthorTimestamp.Format(time.RFC3339)
		}
		committerName = p.Commit.CommitterName
		committerEmail = p.Commit.CommitterEmail
		if !p.Commit.CommitterTimestamp.IsZero() {
			committerTimestamp = p.Commit.CommitterTimestamp.Format(time.RFC3339)
		}
		commitMessage = p.Commit.Message
	}
	// An existing row is kept unchanged except that a NULL host (written
	// before the host was recorded) is filled; a recorded host is never
	// overwritten.
	err = s.insert(&s.provenanceInsert, insertProvenance,
		blobID.Hex(), key.kind, key.path, key.repoPath, key.commitHash,
		authorName, authorEmail, authorTimestamp,
		committerName, committerEmail, committerTimestamp,
		commitMessage, truncated, host)
	if err != nil || !truncated {
		return err
	}
	// The upsert keeps an existing row unchanged; the flag is sticky,
	// so a truncated write marks an existing row and nothing clears it.
	_, err = s.e.Exec(`UPDATE provenance SET locations_truncated = 1
		WHERE blob_id = ? AND type = ? AND path = ? AND repo_path = ? AND commit_hash = ?`,
		blobID.Hex(), key.kind, key.path, key.repoPath, key.commitHash)
	return err
}

func (s *SQLiteStore) GetAllProvenance(blobID types.BlobID) ([]types.Provenance, error) {
	// Try full query with commit metadata columns (new schema)
	result, err := s.getAllProvenanceFull(blobID)
	if err != nil {
		// Fall back to legacy query (old schema without metadata columns)
		return s.getAllProvenanceLegacy(blobID)
	}
	return result, nil
}

// provenanceOrder is the deterministic order of a blob's provenance rows
// (SEC-15). It is a compile-time constant, never built from data. The columns
// are the provenance UNIQUE key, so the order is total; type comes last as the
// tiebreaker. BINARY collation compares bytes, as cmp.Compare does on Go
// strings, so sortProvenance in the memory store yields the same order.
const provenanceOrder = "blob_id, repo_path, path, commit_hash, type"

func (s *SQLiteStore) getAllProvenanceFull(blobID types.BlobID) ([]types.Provenance, error) {
	rows, err := s.e.Query(`SELECT type, path, repo_path, commit_hash,
		author_name, author_email, author_timestamp,
		committer_name, committer_email, committer_timestamp,
		commit_message, locations_truncated, host FROM provenance WHERE blob_id = ?
		ORDER BY `+provenanceOrder, blobID.Hex())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []types.Provenance
	for rows.Next() {
		var provType string
		var path, repoPath, commitHash sql.NullString
		var authorName, authorEmail, authorTS sql.NullString
		var committerName, committerEmail, committerTS sql.NullString
		var commitMessage sql.NullString
		var truncated sql.NullInt64
		var host sql.NullString
		if err := rows.Scan(&provType, &path, &repoPath, &commitHash,
			&authorName, &authorEmail, &authorTS,
			&committerName, &committerEmail, &committerTS,
			&commitMessage, &truncated, &host); err != nil {
			return nil, err
		}
		switch provType {
		case "file":
			result = append(result, types.FileProvenance{FilePath: path.String})
		case "git":
			prov := types.GitProvenance{
				RepoPath:           repoPath.String,
				BlobPath:           path.String,
				LocationsTruncated: truncated.Int64 != 0,
				Host:               host.String,
				HostRecorded:       host.Valid,
			}
			if commitHash.Valid && commitHash.String != "" {
				meta := &types.CommitMetadata{
					CommitID:       commitHash.String,
					AuthorName:     authorName.String,
					AuthorEmail:    authorEmail.String,
					CommitterName:  committerName.String,
					CommitterEmail: committerEmail.String,
					Message:        commitMessage.String,
				}
				if authorTS.Valid && authorTS.String != "" {
					meta.AuthorTimestamp, _ = time.Parse(time.RFC3339, authorTS.String)
				}
				if committerTS.Valid && committerTS.String != "" {
					meta.CommitterTimestamp, _ = time.Parse(time.RFC3339, committerTS.String)
				}
				prov.Commit = meta
			}
			result = append(result, prov)
		case "extended":
			var payload map[string]interface{}
			if path.Valid {
				_ = json.Unmarshal([]byte(path.String), &payload)
			}
			result = append(result, types.ExtendedProvenance{Payload: payload})
		case "archive":
			result = append(result, types.ArchiveProvenance{
				ArchivePath: path.String,
				MemberPath:  repoPath.String,
			})
		}
	}
	if result == nil {
		return []types.Provenance{}, nil
	}
	return result, rows.Err()
}

func (s *SQLiteStore) getAllProvenanceLegacy(blobID types.BlobID) ([]types.Provenance, error) {
	rows, err := s.e.Query("SELECT type, path, repo_path, commit_hash FROM provenance WHERE blob_id = ? ORDER BY "+provenanceOrder, blobID.Hex())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []types.Provenance
	for rows.Next() {
		var provType string
		var path, repoPath, commitHash sql.NullString
		if err := rows.Scan(&provType, &path, &repoPath, &commitHash); err != nil {
			return nil, err
		}
		switch provType {
		case "file":
			result = append(result, types.FileProvenance{FilePath: path.String})
		case "git":
			prov := types.GitProvenance{RepoPath: repoPath.String, BlobPath: path.String}
			if commitHash.Valid && commitHash.String != "" {
				prov.Commit = &types.CommitMetadata{CommitID: commitHash.String}
			}
			result = append(result, prov)
		case "extended":
			var payload map[string]interface{}
			if path.Valid {
				_ = json.Unmarshal([]byte(path.String), &payload)
			}
			result = append(result, types.ExtendedProvenance{Payload: payload})
		case "archive":
			result = append(result, types.ArchiveProvenance{
				ArchivePath: path.String,
				MemberPath:  repoPath.String,
			})
		}
	}
	if result == nil {
		return []types.Provenance{}, nil
	}
	return result, rows.Err()
}

// Rescans can fill missing identity metadata. Never erase a recorded root,
// host or truncation warning, including on rows upgraded from older stores.
const insertBlobLocation = `INSERT INTO blob_locations
	(blob_id, kind, repository, path, absolute_path, commit_hash, commit_ts, working_tree, host, local_repo_root, locations_truncated)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(blob_id, kind, repository, path, absolute_path, commit_hash, working_tree)
	DO UPDATE SET
		host = CASE WHEN blob_locations.host = '' THEN excluded.host ELSE blob_locations.host END,
		local_repo_root = CASE WHEN blob_locations.local_repo_root = '' THEN excluded.local_repo_root ELSE blob_locations.local_repo_root END,
		locations_truncated = MAX(blob_locations.locations_truncated, excluded.locations_truncated)
	WHERE (blob_locations.host = '' AND excluded.host <> '')
	   OR (blob_locations.local_repo_root = '' AND excluded.local_repo_root <> '')
	   OR excluded.locations_truncated > blob_locations.locations_truncated`

const selectBlobLocations = `SELECT kind, repository, path, absolute_path, commit_hash, commit_ts, working_tree, host, local_repo_root, locations_truncated
	FROM blob_locations WHERE blob_id = ?
	ORDER BY blob_id, repository, path, commit_hash, absolute_path, working_tree`

// AddOccurrences inserts every occurrence with one prepared statement. On a
// root store it opens its own transaction; on a txStore (inside ExecBatch) it
// joins the caller's.
func (s *SQLiteStore) AddOccurrences(blobID types.BlobID, occs []types.Occurrence) error {
	if len(occs) == 0 {
		return nil
	}
	if s.db == nil {
		return s.insertOccurrences(blobID, occs)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	if err := (&SQLiteStore{e: tx}).insertOccurrences(blobID, occs); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) insertOccurrences(blobID types.BlobID, occs []types.Occurrence) error {
	stmt, err := s.e.Prepare(insertBlobLocation)
	if err != nil {
		return fmt.Errorf("preparing location insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	blob := blobID.Hex()
	for _, o := range occs {
		var commitTS int64
		if !o.CommitDate.IsZero() {
			commitTS = o.CommitDate.Unix()
		}
		var workingTree int64
		if o.WorkingTree {
			workingTree = 1
		}
		if _, err := stmt.Exec(blob, o.Kind, o.Repository, o.Path, o.AbsolutePath, o.Commit, commitTS, workingTree, o.Host,
			o.LocalRepoRoot, o.LocationsTruncated); err != nil {
			return fmt.Errorf("storing location: %w", err)
		}
	}
	return nil
}

func (s *SQLiteStore) GetOccurrences(blobID types.BlobID) ([]types.Occurrence, error) {
	rows, err := s.getLocations(blobID)
	if err != nil {
		return nil, fmt.Errorf("reading locations: %w", err)
	}
	provs, err := s.GetAllProvenance(blobID)
	if err != nil {
		return nil, fmt.Errorf("reading provenance: %w", err)
	}
	return mergedOccurrences(rows, provs), nil
}

func (s *SQLiteStore) getLocations(blobID types.BlobID) ([]types.Occurrence, error) {
	rows, err := s.e.Query(selectBlobLocations, blobID.Hex())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []types.Occurrence
	for rows.Next() {
		o := types.Occurrence{HostRecorded: true}
		var commitTS, workingTree int64
		if err := rows.Scan(&o.Kind, &o.Repository, &o.Path, &o.AbsolutePath, &o.Commit, &commitTS, &workingTree, &o.Host,
			&o.LocalRepoRoot, &o.LocationsTruncated); err != nil {
			return nil, err
		}
		if commitTS != 0 {
			o.CommitDate = time.Unix(commitTS, 0).UTC()
		}
		o.WorkingTree = workingTree != 0
		out = append(out, o)
	}
	return out, rows.Err()
}

// ListSources returns every distinct provenance and location source across all
// blobs, merged and sorted by mergeSources. Each statement is read to the end
// and closed before the next runs, because the store holds one connection.
func (s *SQLiteStore) ListSources() ([]types.SourceRecord, error) {
	prov, err := s.provenanceSources()
	if err != nil {
		return nil, fmt.Errorf("reading provenance sources: %w", err)
	}
	locs, err := s.locationSources()
	if err != nil {
		return nil, fmt.Errorf("reading location sources: %w", err)
	}
	return mergeSources(append(prov, locs...)), nil
}

func (s *SQLiteStore) provenanceSources() ([]types.SourceRecord, error) {
	rows, err := s.e.Query(`SELECT DISTINCT type, COALESCE(repo_path,''), host, COALESCE(path,'') FROM provenance`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []types.SourceRecord
	for rows.Next() {
		var k provenanceRowKey
		var host sql.NullString
		if err := rows.Scan(&k.kind, &k.repoPath, &host, &k.path); err != nil {
			return nil, err
		}
		out = append(out, provenanceSource(k, host.String, k.kind != "git" || host.Valid))
	}
	return out, rows.Err()
}

func (s *SQLiteStore) locationSources() ([]types.SourceRecord, error) {
	rows, err := s.e.Query(`SELECT DISTINCT kind, repository, host, path, absolute_path FROM blob_locations`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []types.SourceRecord
	for rows.Next() {
		r := types.SourceRecord{HostRecorded: true}
		if err := rows.Scan(&r.Kind, &r.Repository, &r.Host, &r.Path, &r.AbsolutePath); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetProvenance(blobID types.BlobID) (types.Provenance, error) {
	provs, err := s.GetAllProvenance(blobID)
	if err != nil {
		return nil, err
	}
	if len(provs) == 0 {
		return nil, fmt.Errorf("no provenance found for blob %s", blobID.Hex())
	}
	return provs[0], nil
}

func (s *SQLiteStore) ExecBatch(fn func(Store) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	txStore := &SQLiteStore{e: tx}
	if err := fn(txStore); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLiteStore) GetAnnotation(targetType, targetID string) (string, string, error) {
	var status, comment sql.NullString
	err := s.e.QueryRow(
		"SELECT status, comment FROM annotations WHERE target_type = ? AND target_id = ?",
		targetType, targetID,
	).Scan(&status, &comment)
	if err == sql.ErrNoRows {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	return status.String, comment.String, nil
}

func (s *SQLiteStore) GetAnnotationsByType(targetType string) (map[string]string, error) {
	rows, err := s.e.Query(
		"SELECT target_id, status FROM annotations WHERE target_type = ? AND status IS NOT NULL",
		targetType,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]string)
	for rows.Next() {
		var id string
		var status sql.NullString
		if err := rows.Scan(&id, &status); err != nil {
			return nil, err
		}
		if status.Valid {
			result[id] = status.String
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) SetAnnotation(targetType, targetID, status, comment string) error {
	var statusVal, commentVal sql.NullString
	if status != "" {
		statusVal = sql.NullString{String: status, Valid: true}
	}
	if comment != "" {
		commentVal = sql.NullString{String: comment, Valid: true}
	}
	_, err := s.e.Exec(`
		INSERT INTO annotations (target_type, target_id, status, comment, updated_at)
		VALUES (?, ?, ?, ?, datetime('now'))
		ON CONFLICT(target_type, target_id)
		DO UPDATE SET status = excluded.status, comment = excluded.comment, updated_at = excluded.updated_at`,
		targetType, targetID, statusVal, commentVal,
	)
	return err
}

func scanMatches(rows *sql.Rows) ([]*types.Match, error) {
	var result []*types.Match
	for rows.Next() {
		var m types.Match
		var blobIDHex string
		var groupsJSON sql.NullString
		var snippetBefore, snippetMatching, snippetAfter []byte
		var validationStatus, validationMessage, validationTimestamp, validationDetails sql.NullString
		var validationConfidence sql.NullFloat64
		var findingID, namedGroups sql.NullString
		var startLine, startColumn, endLine, endColumn sql.NullInt64
		err := rows.Scan(&blobIDHex, &m.RuleID, &m.RuleName, &m.StructuralID, &m.Location.Offset.Start, &m.Location.Offset.End,
			&snippetBefore, &snippetMatching, &snippetAfter, &groupsJSON,
			&validationStatus, &validationConfidence, &validationMessage, &validationTimestamp, &validationDetails,
			&findingID, &namedGroups, &startLine, &startColumn, &endLine, &endColumn)
		if err != nil {
			return nil, err
		}
		m.BlobID, _ = types.ParseBlobID(blobIDHex)
		m.Snippet = types.Snippet{Before: snippetBefore, Matching: snippetMatching, After: snippetAfter}
		if groupsJSON.Valid {
			m.Groups, _ = deserializeGroups(groupsJSON.String)
		}
		m.FindingID = findingID.String
		if namedGroups.Valid {
			if err := json.Unmarshal([]byte(namedGroups.String), &m.NamedGroups); err != nil {
				return nil, fmt.Errorf("decoding named groups for match %s: %w", m.StructuralID, err)
			}
		}
		if validationStatus.Valid {
			m.ValidationResult = &types.ValidationResult{
				Status:     types.ValidationStatus(validationStatus.String),
				Confidence: validationConfidence.Float64,
				Message:    validationMessage.String,
			}
			if validationTimestamp.Valid {
				m.ValidationResult.ValidatedAt, _ = time.Parse(time.RFC3339, validationTimestamp.String)
			}
			if validationDetails.Valid {
				if err := json.Unmarshal([]byte(validationDetails.String), &m.ValidationResult.Details); err != nil {
					return nil, fmt.Errorf("decoding validation details for match %s: %w", m.StructuralID, err)
				}
			}
		}
		// Populate m.Location.Source from the line/column values
		if startLine.Valid {
			m.Location.Source.Start.Line = int(startLine.Int64)
		}
		if startColumn.Valid {
			m.Location.Source.Start.Column = int(startColumn.Int64)
		}
		if endLine.Valid {
			m.Location.Source.End.Line = int(endLine.Int64)
		}
		if endColumn.Valid {
			m.Location.Source.End.Column = int(endColumn.Int64)
		}
		result = append(result, &m)
	}
	if result == nil {
		return []*types.Match{}, nil
	}
	return result, rows.Err()
}

func serializeGroups(groups [][]byte) (string, error) {
	if groups == nil {
		return "null", nil
	}
	encoded := make([]string, len(groups))
	for i, g := range groups {
		encoded[i] = base64.StdEncoding.EncodeToString(g)
	}
	data, _ := json.Marshal(encoded)
	return string(data), nil
}

func deserializeGroups(data string) ([][]byte, error) {
	if data == "" || data == "null" {
		return nil, nil
	}
	var encoded []string
	if err := json.Unmarshal([]byte(data), &encoded); err != nil {
		return nil, err
	}
	result := make([][]byte, len(encoded))
	for i, e := range encoded {
		result[i], _ = base64.StdEncoding.DecodeString(e)
	}
	return result, nil
}
