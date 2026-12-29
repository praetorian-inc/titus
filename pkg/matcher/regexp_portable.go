//go:build !wasm

package matcher

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dlclark/regexp2"
	"github.com/praetorian-inc/titus/pkg/types"
)

const parallelThreshold = 10000 // bytes

const retryBlacklistThreshold = 3 // timeout count before a rule is blacklisted per scan

// retryJob holds a timed-out (content, blobID, rule) triple that will be
// replayed single-threaded by DrainTimedOut after the main parallel pass.
type retryJob struct {
	content []byte
	blobID  types.BlobID
	rule    *types.Rule
	// Non-first chunks need the original coordinates, not the
	// entire prefix (which would keep the whole file alive until drain).
	start  int
	origin types.SourcePoint
	// Portable windows own matches starting in [from, until) in runes.
	// Zero until denotes the entire input, including EOF.
	from, until int
	detached    bool // previous search origin is outside this window
}

func (j retryJob) locate(matches []*types.Match) {
	types.PopulateSourcePositions(j.content, matches)
	if j.start == 0 {
		return
	}
	absolute := func(p types.SourcePoint) types.SourcePoint {
		if p.Line == 1 {
			p.Column += j.origin.Column - 1
		}
		p.Line += j.origin.Line - 1
		return p
	}
	for _, hit := range matches {
		AdjustMatchOffset(hit, Chunk{StartOffset: j.start}, j.rule.StructuralID)
		hit.Location.Source.Start = absolute(hit.Location.Source.Start)
		hit.Location.Source.End = absolute(hit.Location.Source.End)
	}
}

// PortableRegexpMatcher implements Matcher using regexp2 for native (non-WASM) builds.
// This is the non-CGO alternative to HyperscanMatcher, offering portability at the cost of performance.
//
// Performance Trade-offs:
// - Does NOT require CGO (can compile with CGO_ENABLED=0)
// - Slower than HyperscanMatcher (typically 5-15x depending on pattern complexity)
// - Uses pure Go regexp2 library (github.com/dlclark/regexp2)
// - Suitable for library mode where CGO dependencies are undesirable
//
// Unlike HyperscanMatcher which uses a two-stage pipeline (Hyperscan for location + Go regexp for captures),
// PortableRegexpMatcher performs pattern matching and capture extraction in a single pass using regexp2.
//
// Thread Safety: Match and MatchWithBlobID are safe for concurrent use on the same instance.
// Each call owns its own location-keyed Deduplicator, so one blob's matches can never be
// suppressed as duplicates of another blob's (the same secret in two files is two matches).
// The regexCache and groupNameCache are read-only after initialization (safe for concurrent reads).
// The retry queue and blacklist are mutex-protected. DrainTimedOut temporarily raises the
// per-regex timeout, so call it only after every concurrent Match call has returned.
type PortableRegexpMatcher struct {
	rules          []*types.Rule
	regexCache     map[string]*regexp2.Regexp // read-only after init, safe for concurrent reads
	detachedCache  map[string]*regexp2.Regexp
	groupNameCache map[string][]string // read-only after init, safe for concurrent reads
	contextLines   int
	warnf          func(string, ...any)
	matchTimeout   time.Duration // initial per-match timeout; 500ms by default

	retryQueue

	// blacklistMu protects blacklist, which tracks per-rule timeout counts.
	blacklistMu sync.Mutex
	blacklist   map[string]int // ruleID → timeout count
}

// NewPortableRegexp creates a new portable regexp-based matcher (non-CGO).
// This matcher is functionally equivalent to RegexpMatcher (used in WASM builds)
// but is available for native builds as an alternative to HyperscanMatcher.
//
// Use this when:
// - CGO is disabled or unavailable (library mode)
// - Cross-compilation without CGO dependencies
// - Benchmarking CGO vs non-CGO performance
func NewPortableRegexp(rules []*types.Rule, contextLines int, warnf func(string, ...any)) (*PortableRegexpMatcher, error) {
	return NewPortableRegexpWithTimeout(rules, contextLines, warnf, 5*time.Second)
}

// NewPortableRegexpWithTimeout creates a portable regexp-based matcher with a configurable
// initial match timeout. Exposed primarily for testing: pass a very short timeout (e.g. 1ms)
// to reliably trigger the retry queue without requiring catastrophic backtracking patterns.
// Production callers should use NewPortableRegexp, which applies the default 500ms timeout.
func NewPortableRegexpWithTimeout(rules []*types.Rule, contextLines int, warnf func(string, ...any), matchTimeout time.Duration) (*PortableRegexpMatcher, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules provided")
	}
	if matchTimeout <= 0 {
		matchTimeout = 5 * time.Second
	}

	m := &PortableRegexpMatcher{
		rules:          rules,
		regexCache:     make(map[string]*regexp2.Regexp),
		groupNameCache: make(map[string][]string),
		contextLines:   contextLines,
		warnf:          warnf,
		matchTimeout:   matchTimeout,
		blacklist:      make(map[string]int),
	}

	// Pre-compile all patterns to catch errors early
	for _, rule := range rules {
		re, err := compileTimedRegexp(rule.Pattern, matchTimeout)
		if err != nil {
			return nil, fmt.Errorf("failed to compile pattern %q for rule %s: %w", rule.Pattern, rule.ID, err)
		}
		m.regexCache[rule.Pattern] = re
		// Cache group names for this pattern
		m.groupNameCache[rule.Pattern] = re.GetGroupNames()
		if strings.Contains(rule.Pattern, `\G`) {
			first, err := detachedRegexp(rule.Pattern, matchTimeout)
			if err != nil {
				return nil, fmt.Errorf("compile window pattern for rule %s: %w", rule.ID, err)
			}
			if m.detachedCache == nil {
				m.detachedCache = make(map[string]*regexp2.Regexp)
			}
			m.detachedCache[rule.Pattern] = first
		}
	}

	return m, nil
}

// regexp2 treats the supplied search offset as \G. When the actual origin
// is before the window, pin \G to the unreachable start of the left overlap
// for the first search only. Preserve escaped backslashes (literal "\\G").
func detachedRegexp(pattern string, timeout time.Duration) (*regexp2.Regexp, error) {
	pattern = strings.NewReplacer(`\\`, `\\`, `\G`, `\A`).Replace(pattern)
	return compileTimedRegexp(pattern, timeout)
}

func compileTimedRegexp(pattern string, timeout time.Duration) (*regexp2.Regexp, error) {
	re, err := regexp2.Compile(pattern, regexp2.RE2|regexp2.Multiline)
	if err != nil {
		re, err = regexp2.Compile(pattern, regexp2.None)
		if err != nil {
			return nil, err
		}
	}
	re.MatchTimeout = timeout
	return re, nil
}

// Match scans content against all loaded rules.
func (m *PortableRegexpMatcher) Match(content []byte) ([]*types.Match, error) {
	blobID := types.ComputeBlobID(content)
	return m.MatchWithBlobID(content, blobID)
}

// MatchWithBlobID scans content with a known BlobID.
func (m *PortableRegexpMatcher) MatchWithBlobID(content []byte, blobID types.BlobID) ([]*types.Match, error) {
	if len(content) >= parallelThreshold {
		return m.matchParallel(content, blobID)
	}
	return m.matchSequential(content, blobID)
}

// matchSequential performs sequential matching (existing logic).
func (m *PortableRegexpMatcher) matchSequential(content []byte, blobID types.BlobID) ([]*types.Match, error) {
	// Estimate capacity: ~2% of rules typically match
	estimatedMatches := len(m.rules) / 50
	if estimatedMatches < 10 {
		estimatedMatches = 10
	}
	matches := make([]*types.Match, 0, estimatedMatches)
	// Per-call, location-keyed: a repeated secret at different offsets (or in
	// another blob scanned concurrently) is a distinct match. Collapsing equal
	// secret values into one finding happens downstream via FindingID.
	dedup := NewDeduplicator()
	contentRunes := []rune(string(content))

	for _, rule := range m.rules {
		re := m.regexCache[rule.Pattern]
		if re == nil {
			continue
		}

		// Find first match
		match, err := re.FindRunesMatch(contentRunes)
		if err != nil {
			if strings.Contains(err.Error(), "match timeout") {
				// Warn immediately so operators can observe timeout rate, then queue for
				// single-threaded retry to recover findings lost to CPU-starvation timeouts.
				if m.warnf != nil {
					m.warnf("[warn] rule %s regex timeout on blob %s (skipping rule for this blob)\n", rule.ID, blobID.Hex())
				}
				m.enqueueOrBlacklist(retryJob{content: content, blobID: blobID, rule: rule})
			} else if m.warnf != nil {
				m.warnf("[warn] rule %s regex error on blob %s (skipping rule for this blob): %v\n", rule.ID, blobID.Hex(), err)
			}
			continue
		}

		cursor := matchCursor{content: content}
		for match != nil {
			result := cursor.buildMatch(blobID, rule, match, m.groupNameCache[rule.Pattern], m.contextLines)

			// Deduplicate
			if !dedup.IsDuplicate(result) {
				dedup.Add(result)
				matches = append(matches, result)
			}

			// Find next match
			match, err = re.FindNextMatch(match)
			if err != nil {
				if strings.Contains(err.Error(), "match timeout") {
					if m.warnf != nil {
						m.warnf("[warn] rule %s regex timeout on blob %s (skipping rule for this blob)\n", rule.ID, blobID.Hex())
					}
					m.enqueueOrBlacklist(retryJob{content: content, blobID: blobID, rule: rule})
				} else if m.warnf != nil {
					m.warnf("[warn] rule %s regex error on blob %s (skipping rule for this blob): %v\n", rule.ID, blobID.Hex(), err)
				}
				break
			}
		}
	}

	return matches, nil
}

// Don't split a valid sequence, even when the bytes around it aren't UTF-8.
func runeBoundary(content []byte, at int) int {
	if at == len(content) || utf8.RuneStart(content[at]) {
		return at
	}
	for i := at - 1; i >= max(0, at-utf8.UTFMax+1); i-- {
		if utf8.RuneStart(content[i]) {
			if _, n := utf8.DecodeRune(content[i:]); i+n > at {
				return i
			}
			break
		}
	}
	return at
}

func decodeRunes(buf []rune, content []byte) []rune {
	if cap(buf) < len(content) {
		if n := utf8.RuneCount(content); cap(buf) < n {
			buf = make([]rune, 0, n)
		}
	}
	for len(content) > 0 {
		r, size := rune(content[0]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRune(content)
		}
		buf = append(buf, r)
		content = content[size:]
	}
	return buf
}

// Decode one window at a time, shared by all rule workers. An interior
// window has context on both sides so anchors and lookarounds don't see
// the ownership boundary as a new file. Only one window owns each start.
func (m *PortableRegexpMatcher) matchParallel(content []byte, blobID types.BlobID) ([]*types.Match, error) {
	workers := min(runtime.GOMAXPROCS(0), len(m.rules))
	results := make([][]*types.Match, workers)
	var resume []int
	if len(content) > defaultMaxChunkSize {
		resume = make([]int, len(m.rules))
	}
	var runes []rune
	for first := 0; first < len(content); {
		start := runeBoundary(content, max(0, first-defaultMaxOverlapBytes))
		end := runeBoundary(content, start+min(defaultMaxChunkSize, len(content)-start))
		next := end
		if end < len(content) {
			next = runeBoundary(content, end-defaultMaxOverlapBytes)
		}
		window := content[start:end:end]
		runes = decodeRunes(runes[:0], window)
		from := utf8.RuneCount(content[start:first])
		until := len(runes) + 1
		if next < end {
			until = len(runes) - utf8.RuneCount(content[next:end])
		}

		var jobs atomic.Int64
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				out := results[w]
				for {
					i := int(jobs.Add(1)) - 1
					if i >= len(m.rules) {
						break
					}
					rule := m.rules[i]
					re := m.regexCache[rule.Pattern]
					initial, begin := re, from
					if resume != nil && resume[i] > first {
						begin += utf8.RuneCount(content[first:resume[i]])
					} else if first != 0 && resume[i] < first {
						if detached := m.detachedCache[rule.Pattern]; detached != nil {
							if resume[i] >= start {
								begin = utf8.RuneCount(content[start:resume[i]])
							} else {
								initial = detached
							}
						}
					}
					cursor := matchCursor{content: content, bytePos: start}
					hit, err := initial.FindRunesMatchStartingAt(runes, begin)
					for hit != nil && hit.Index < until {
						out = append(out, cursor.buildMatch(blobID, rule, hit, m.groupNameCache[rule.Pattern], m.contextLines))
						if resume != nil {
							resume[i] = cursor.bytePos
							// FindNextMatch advances one rune after an empty hit.
							if hit.Length == 0 && cursor.bytePos < len(content) {
								_, size := utf8.DecodeRune(content[cursor.bytePos:])
								resume[i] += size
							}
						}
						if hit.Index+hit.Length >= until {
							break
						}
						hit, err = re.FindNextMatch(hit)
					}
					if err != nil {
						if strings.Contains(err.Error(), "match timeout") {
							if m.warnf != nil {
								m.warnf("[warn] rule %s regex timeout on blob %s\n", rule.ID, blobID.Hex())
							}
							j := retryJob{content: window, blobID: blobID, rule: rule, start: start, from: begin, until: until}
							j.detached = initial != re
							j.origin.Line, j.origin.Column = types.ComputeLineColumn(content, start)
							m.enqueueOrBlacklist(j)
						} else if m.warnf != nil {
							m.warnf("[warn] rule %s regex error on blob %s: %v\n", rule.ID, blobID.Hex(), err)
						}
					}
				}
				results[w] = out
			})
		}
		wg.Wait()
		first = next
	}

	// Preallocate once, including a non-nil empty slice for JSON clients.
	count := 0
	for _, found := range results {
		count += len(found)
	}
	allMatches := make([]*types.Match, 0, count)
	dedup := NewDeduplicator()
	for _, found := range results {
		for _, match := range found {
			if !dedup.IsDuplicate(match) {
				dedup.Add(match)
				allMatches = append(allMatches, match)
			}
		}
	}

	// Sort matches into a canonical order so downstream filters
	// (entropy check, cross-rule dedup) are deterministic across runs.
	sort.Slice(allMatches, func(i, j int) bool {
		mi, mj := allMatches[i], allMatches[j]
		if mi.Location.Offset.Start != mj.Location.Offset.Start {
			return mi.Location.Offset.Start < mj.Location.Offset.Start
		}
		if mi.Location.Offset.End != mj.Location.Offset.End {
			return mi.Location.Offset.End < mj.Location.Offset.End
		}
		return mi.RuleID < mj.RuleID
	})

	return allMatches, nil
}

// enqueueOrBlacklist applies the per-rule blacklist and queue-cap checks before
// appending a retry job. Call this at every timeout site instead of directly
// appending to retryJobs.
// As in Vectorscan, each timed-out window counts separately. Otherwise one
// large blob could queue hundreds of long retries for the same rule.
//
// Behaviour:
//   - If the rule has already been blacklisted (count > threshold), the job is
//     silently dropped.
//   - On the K-th timeout (count == threshold) the rule is blacklisted and one
//     warning is emitted; no job is enqueued.
//   - On counts 1 … K-1, the job is enqueued subject to the queue cap.
//   - If either queue limit would be exceeded, DrainTimedOut reports the drop.
func (m *PortableRegexpMatcher) enqueueOrBlacklist(j retryJob) {
	m.blacklistMu.Lock()
	m.blacklist[j.rule.ID]++
	count := m.blacklist[j.rule.ID]
	m.blacklistMu.Unlock()

	if count == retryBlacklistThreshold {
		if m.warnf != nil {
			m.warnf("[warn] rule %s disabled after %d timeouts (likely catastrophic backtracking — skipping remaining blobs)\n",
				j.rule.ID, retryBlacklistThreshold)
		}
		return
	}
	if count > retryBlacklistThreshold {
		// Already blacklisted; silently skip.
		return
	}

	m.enqueue(j)
}

// DrainTimedOut replays any blobs that timed out during the main parallel scan,
// this time single-threaded and with a longer timeout (30s) to avoid false drops
// caused by CPU contention between workers. Only if a blob times out again is it
// truly abandoned (catastrophic backtracking) and the warning emitted.
//
// Call this once after the main parallel scan (after all workers have joined) and
// feed the returned matches through the same store pipeline as normal matches.
// Near-zero cost when no timeouts occurred; overhead is proportional to actual
// timeout count.
func (m *PortableRegexpMatcher) DrainTimedOut() ([]*types.Match, error) {
	jobs := m.take(m.warnf)

	retryTimeout := 10 * m.matchTimeout
	if retryTimeout > 30*time.Second {
		retryTimeout = 30 * time.Second
	}

	var all []*types.Match
	for i, j := range jobs {
		jobs[i].content = nil
		re := m.regexCache[j.rule.Pattern]
		if re == nil {
			continue
		}

		// Temporarily raise timeout for the retry pass; use defer so it is
		// always restored even if the work panics.
		jobMatches := func() []*types.Match {
			orig := re.MatchTimeout
			re.MatchTimeout = retryTimeout
			defer func() { re.MatchTimeout = orig }()

			contentRunes := decodeRunes(nil, j.content)

			initial := re
			if j.detached {
				initial = m.detachedCache[j.rule.Pattern]
				orig := initial.MatchTimeout
				initial.MatchTimeout = retryTimeout
				defer func() { initial.MatchTimeout = orig }()
			}
			match, err := initial.FindRunesMatchStartingAt(contentRunes, j.from)
			if err != nil {
				if strings.Contains(err.Error(), "match timeout") {
					// Still times out with 30s: genuine catastrophic backtracking.
					if m.warnf != nil {
						m.warnf("[warn] rule %s regex timeout on blob %s (skipping rule for this blob)\n", j.rule.ID, j.blobID.Hex())
					}
				} else if m.warnf != nil {
					m.warnf("[warn] rule %s regex error on blob %s (skipping rule for this blob): %v\n", j.rule.ID, j.blobID.Hex(), err)
				}
				return nil
			}

			var found []*types.Match
			cursor := matchCursor{content: j.content}
			for match != nil && (j.until == 0 || match.Index < j.until) {
				result := cursor.buildMatch(j.blobID, j.rule, match, m.groupNameCache[j.rule.Pattern], m.contextLines)
				found = append(found, result)
				if j.until != 0 && match.Index+match.Length >= j.until {
					break
				}

				match, err = re.FindNextMatch(match)
				if err != nil {
					if strings.Contains(err.Error(), "match timeout") {
						if m.warnf != nil {
							m.warnf("[warn] rule %s regex timeout on blob %s (skipping rule for this blob)\n", j.rule.ID, j.blobID.Hex())
						}
					} else if m.warnf != nil {
						m.warnf("[warn] rule %s regex error on blob %s (skipping rule for this blob): %v\n", j.rule.ID, j.blobID.Hex(), err)
					}
					break
				}
			}
			j.locate(found)
			return found
		}()

		all = append(all, jobMatches...)
	}

	return all, nil
}

// Close releases resources (no-op for regexp).
func (m *PortableRegexpMatcher) Close() error {
	return nil
}
