package matcher

import (
	"time"

	"github.com/dlclark/regexp2"
	"github.com/praetorian-inc/titus/pkg/types"
)

func init() {
	// regexp2's internal "fast clock" only ticks every 100ms by default,
	// making any MatchTimeout shorter than ~200ms effectively meaningless.
	// Must be called before any regexp2.Compile with MatchTimeout set.
	regexp2.SetTimeoutCheckPeriod(10 * time.Millisecond)
}

// Matcher scans content for rule matches.
type Matcher interface {
	// Match scans content against all loaded rules.
	// Returns matches with offsets and capture groups.
	Match(content []byte) ([]*types.Match, error)

	// MatchWithBlobID scans content with a known BlobID.
	MatchWithBlobID(content []byte, blobID types.BlobID) ([]*types.Match, error)

	// DrainTimedOut replays any (content, blobID, rule) triples that timed out
	// during the main parallel scan, running them single-threaded with a longer
	// timeout to eliminate false drops caused by CPU-contention scheduler starvation.
	// Must be called after all parallel workers have finished (after g.Wait()).
	// Returns nil, nil when no timeouts were recorded (the common case).
	DrainTimedOut() ([]*types.Match, error)

	// Close releases resources (e.g., Hyperscan scratch space).
	Close() error
}

// RetryReporter is implemented by matchers that queue timed-out work for
// DrainTimedOut. Scan callers use it to keep the location of a blob whose
// matches arrive only from the retry pass.
type RetryReporter interface {
	// HasPendingRetry reports whether a retry job for blobID is queued.
	HasPendingRetry(blobID types.BlobID) bool
}

// HasPendingRetry reports whether m has a queued retry job for blobID. It is
// false when m does not queue retries.
func HasPendingRetry(m Matcher, blobID types.BlobID) bool {
	r, ok := m.(RetryReporter)
	return ok && r.HasPendingRetry(blobID)
}

// MatchIsolated scans one blob using the compiled rules from New. Finish any
// retries before filtering and ranking, without changing the shared matcher
// or exposing this blob to a subsequent request's drain.
func MatchIsolated(m Matcher, content []byte, id types.BlobID, canValidate func(string) bool) ([]*types.Match, error) {
	switch layer := m.(type) {
	case *dedupMatcher:
		hits, err := MatchIsolated(layer.inner, content, id, canValidate)
		ranker := *layer.dedup
		if canValidate != nil {
			ranker.SetCanValidate(canValidate)
		}
		return ranker.Deduplicate(hits), err
	case *filteringMatcher:
		hits, err := MatchIsolated(layer.inner, content, id, canValidate)
		return layer.filter(hits), err
	case interface{ isolated() Matcher }:
		m = layer.isolated()
	default:
		// WASM does not queue retries.
		return m.MatchWithBlobID(content, id)
	}
	hits, err := m.MatchWithBlobID(content, id)
	if err != nil || !HasPendingRetry(m, id) {
		return hits, err
	}
	recovered, err := m.DrainTimedOut()
	if err != nil || len(hits) == 0 {
		return recovered, err
	}
	// A timeout in FindNextMatch replays matches already emitted.
	seen := make(map[string]bool, len(hits))
	for _, hit := range hits {
		seen[hit.StructuralID] = true
	}
	for _, hit := range recovered {
		if !seen[hit.StructuralID] {
			hits = append(hits, hit)
		}
	}
	return hits, nil
}

// Config for matcher initialization.
type Config struct {
	// Rules to compile and load into the matcher
	Rules []*types.Rule

	// MaxMatchesPerBlob limits matches returned per blob (0 = unlimited)
	MaxMatchesPerBlob int

	// ContextLines is the number of lines of context to extract before/after matches (0 = none)
	ContextLines int

	// WarnFunc, if non-nil, is called for non-fatal regex warnings
	// (timeouts, pattern errors). If nil, warnings are silently discarded.
	WarnFunc func(format string, args ...any)

	// MatchTimeout is the per-match timeout for regexp2 pattern execution.
	// If zero, the default of 5s is used. The retry pass uses a longer
	// timeout derived from this value (10x, capped at 30s).
	MatchTimeout time.Duration
}
