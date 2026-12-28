//go:build wasm

package matcher

import (
	"fmt"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/praetorian-inc/titus/pkg/types"
)

// RegexpMatcher implements Matcher using regexp2 for Perl-style regex support.
// Used for WASM builds where Hyperscan (CGO) is unavailable.
// Unlike HyperscanMatcher which uses a two-stage pipeline, RegexpMatcher
// performs pattern matching and capture extraction in a single pass.
type RegexpMatcher struct {
	rules        []*types.Rule
	regexCache   map[string]*regexp2.Regexp
	contextLines int
	warnf        func(string, ...any)
	matchTimeout time.Duration
}

// NewRegexp creates a new regexp-based matcher with the default 5s timeout.
func NewRegexp(rules []*types.Rule, contextLines int, warnf func(string, ...any)) (*RegexpMatcher, error) {
	return NewRegexpWithTimeout(rules, contextLines, warnf, 5*time.Second)
}

// NewRegexpWithTimeout creates a new regexp-based matcher with a configurable
// per-match timeout. Production callers should use NewRegexp, which applies
// the default 5s timeout.
func NewRegexpWithTimeout(rules []*types.Rule, contextLines int, warnf func(string, ...any), matchTimeout time.Duration) (*RegexpMatcher, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules provided")
	}
	if matchTimeout <= 0 {
		matchTimeout = 5 * time.Second
	}

	m := &RegexpMatcher{
		rules:        rules,
		regexCache:   make(map[string]*regexp2.Regexp),
		contextLines: contextLines,
		warnf:        warnf,
		matchTimeout: matchTimeout,
	}

	// Pre-compile all patterns to catch errors early
	for _, rule := range rules {
		// Try RE2 mode first (safer, no backtracking)
		re, err := regexp2.Compile(rule.Pattern, regexp2.RE2|regexp2.Multiline)
		if err != nil {
			// Fallback to default Perl-compatible mode if RE2 fails (for advanced features like (?x))
			re, err = regexp2.Compile(rule.Pattern, regexp2.None)
			if err != nil {
				return nil, fmt.Errorf("failed to compile pattern %q for rule %s: %w", rule.Pattern, rule.ID, err)
			}
		}
		// Set timeout to prevent catastrophic backtracking
		re.MatchTimeout = matchTimeout
		m.regexCache[rule.Pattern] = re
	}

	return m, nil
}

// Match scans content against all loaded rules.
func (m *RegexpMatcher) Match(content []byte) ([]*types.Match, error) {
	blobID := types.ComputeBlobID(content)
	return m.MatchWithBlobID(content, blobID)
}

// MatchWithBlobID scans content with a known BlobID.
func (m *RegexpMatcher) MatchWithBlobID(content []byte, blobID types.BlobID) ([]*types.Match, error) {
	var matches []*types.Match
	dedup := NewDeduplicator()
	contentStr := string(content)

	for _, rule := range m.rules {
		re := m.regexCache[rule.Pattern]
		if re == nil {
			continue
		}

		// Find first match
		match, err := re.FindStringMatch(contentStr)
		if err != nil {
			if m.warnf != nil {
				if strings.Contains(err.Error(), "match timeout") {
					m.warnf("[warn] rule %s regex timeout on blob %s (skipping rule for this blob)\n", rule.ID, blobID.Hex())
				} else {
					m.warnf("[warn] rule %s regex error on blob %s (skipping rule for this blob): %v\n", rule.ID, blobID.Hex(), err)
				}
			}
			continue
		}

		cursor := matchCursor{content: content}
		for match != nil {
			result := cursor.buildMatch(blobID, rule, match, re.GetGroupNames(), m.contextLines)

			// Deduplicate
			if !dedup.IsDuplicate(result) {
				dedup.Add(result)
				matches = append(matches, result)
			}

			// Find next match
			match, err = re.FindNextMatch(match)
			if err != nil {
				if m.warnf != nil {
					if strings.Contains(err.Error(), "match timeout") {
						m.warnf("[warn] rule %s regex timeout on blob %s (skipping rule for this blob)\n", rule.ID, blobID.Hex())
					} else {
						m.warnf("[warn] rule %s regex error on blob %s (skipping rule for this blob): %v\n", rule.ID, blobID.Hex(), err)
					}
				}
				break
			}
		}
	}

	return matches, nil
}

// DrainTimedOut is a no-op for the WASM RegexpMatcher: WASM runs single-threaded
// so there is no CPU-contention starvation and timeouts are genuine backtracking.
func (m *RegexpMatcher) DrainTimedOut() ([]*types.Match, error) {
	return nil, nil
}

// Close releases resources (no-op for regexp).
func (m *RegexpMatcher) Close() error {
	return nil
}
