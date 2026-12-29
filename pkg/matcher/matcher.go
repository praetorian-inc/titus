package matcher

import (
	"sync"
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

// Session is shared by all blob workers in one request. Only timeout counts
// cross blob boundaries. Set CanValidate before the first call to Match.
type Session struct {
	CanValidate func(string) bool
	mu          sync.Mutex
	timeouts    map[string]int
}

// Match finishes a blob's retries before filtering and ranking, without
// changing the shared matcher or exposing the blob to another worker.
func (s *Session) Match(m Matcher, content []byte, id types.BlobID) ([]*types.Match, error) {
	switch layer := m.(type) {
	case *dedupMatcher:
		hits, err := s.Match(layer.inner, content, id)
		ranker := *layer.dedup
		if s.CanValidate != nil {
			ranker.SetCanValidate(s.CanValidate)
		}
		return ranker.Deduplicate(hits), err
	case *filteringMatcher:
		hits, err := s.Match(layer.inner, content, id)
		return layer.filter(hits), err
	case interface{ isolated(*Session) Matcher }:
		m = layer.isolated(s)
	default:
		// WASM does not queue retries.
		return m.MatchWithBlobID(content, id)
	}
	hits, err := m.MatchWithBlobID(content, id)
	if err != nil {
		return hits, err
	}
	return mergeRetries(m, id, hits)
}

func mergeRetries(m Matcher, id types.BlobID, hits []*types.Match) ([]*types.Match, error) {
	if !HasPendingRetry(m, id) {
		return hits, nil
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
