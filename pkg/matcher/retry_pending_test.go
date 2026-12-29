//go:build !wasm

package matcher

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var retryPendingRule = &types.Rule{
	ID:      "retry-pending-rule",
	Name:    "Retry Pending Rule",
	Pattern: `SECRET_KEY=([A-Z0-9]{20})`,
}

// TestPortableRegexp_HasPendingRetryTracksQueue: a blob is pending from the
// moment its job is queued until DrainTimedOut takes the queue.
func TestPortableRegexp_HasPendingRetryTracksQueue(t *testing.T) {
	m, err := NewPortableRegexp([]*types.Rule{retryPendingRule}, 0, nil)
	require.NoError(t, err)

	queued := []byte("SECRET_KEY=ABCDEFGHIJ1234567890\n")
	other := []byte("nothing here\n")
	queuedID, otherID := types.ComputeBlobID(queued), types.ComputeBlobID(other)

	assert.False(t, m.HasPendingRetry(queuedID), "no job queued yet")
	m.enqueueOrBlacklist(retryJob{content: queued, blobID: queuedID, rule: retryPendingRule})
	assert.True(t, m.HasPendingRetry(queuedID))
	assert.False(t, m.HasPendingRetry(otherID))

	retried, err := m.DrainTimedOut()
	require.NoError(t, err)
	require.Len(t, retried, 1)
	assert.Equal(t, queuedID, retried[0].BlobID)
	assert.False(t, m.HasPendingRetry(queuedID), "DrainTimedOut must clear the pending set")
}

// TestPortableRegexp_DroppedJobIsNotPending: a job dropped at the queue cap is
// never retried, so its blob is not pending. This also bounds the pending set
// by retryQueueCap.
func TestPortableRegexp_DroppedJobIsNotPending(t *testing.T) {
	m, err := NewPortableRegexp([]*types.Rule{retryPendingRule}, 0, nil)
	require.NoError(t, err)
	m.retryJobs = make([]retryJob, retryQueueCap)

	content := []byte("SECRET_KEY=ABCDEFGHIJ1234567890\n")
	id := types.ComputeBlobID(content)
	m.enqueueOrBlacklist(retryJob{content: content, blobID: id, rule: retryPendingRule})

	assert.Equal(t, 1, m.retryDropped)
	assert.False(t, m.HasPendingRetry(id))
	assert.Empty(t, m.retryBlobs)
}

func TestRetryByteBudgetAndBufferOwnership(t *testing.T) {
	var warnings int
	m, err := NewPortableRegexp([]*types.Rule{retryPendingRule}, 0, func(string, ...any) { warnings++ })
	require.NoError(t, err)
	input := []byte("SECRET_KEY=ABCDEFGHIJ1234567890")
	id := types.ComputeBlobID(input)
	// Leave exactly enough space for the first input without allocating 256 MiB.
	m.retryBytes = retryByteCap - len(input)
	m.enqueue(retryJob{content: input, blobID: id, rule: retryPendingRule})
	clear(input)
	other := types.ComputeBlobID(input)
	m.enqueue(retryJob{content: input, blobID: other, rule: retryPendingRule})
	require.True(t, m.HasPendingRetry(id))
	require.False(t, m.HasPendingRetry(other))
	matches, err := m.DrainTimedOut()
	require.NoError(t, err)
	require.Len(t, matches, 1)
	assert.Equal(t, "SECRET_KEY=ABCDEFGHIJ1234567890", string(matches[0].Snippet.Matching))
	require.Equal(t, 1, warnings)

	m.enqueue(retryJob{content: input, blobID: other, rule: retryPendingRule})
	require.True(t, m.HasPendingRetry(other))
	_, err = m.DrainTimedOut()
	require.NoError(t, err)
	assert.Equal(t, 1, warnings, "previous drops must not be reported again")
}

func TestRetryRulesShareOneOwnedInput(t *testing.T) {
	input := []byte("SECRET_KEY=ABCDEFGHIJ1234567890")
	id := types.ComputeBlobID(input)
	other := &types.Rule{ID: "second", Pattern: `SECRET_KEY=([A-Z]+)`}
	m, err := NewPortableRegexp([]*types.Rule{retryPendingRule, other}, 0, nil)
	require.NoError(t, err)
	m.retryBytes = retryByteCap - len(input)
	for _, rule := range []*types.Rule{retryPendingRule, retryPendingRule, other} {
		m.enqueue(retryJob{content: input, blobID: id, rule: rule})
	}
	clear(input)
	require.Zero(t, m.retryDropped, "duplicates and additional rules must not spend input budget")
	matches, err := m.DrainTimedOut()
	require.NoError(t, err)
	require.Len(t, matches, 2)
	assert.ElementsMatch(t, []string{retryPendingRule.ID, other.ID}, []string{matches[0].RuleID, matches[1].RuleID})
}

// noRetryMatcher is a Matcher that does not implement RetryReporter.
type noRetryMatcher struct{ Matcher }

// TestHasPendingRetry_ForwardsThroughWrappers: the filtering and dedup
// wrappers that New puts around the engine forward HasPendingRetry, and a
// matcher without retry support reports false.
func TestHasPendingRetry_ForwardsThroughWrappers(t *testing.T) {
	rules := []*types.Rule{retryPendingRule}
	inner, err := NewPortableRegexp(rules, 0, nil)
	require.NoError(t, err)
	wrapped := newDedupMatcher(newFilteringMatcher(inner, rules), rules)

	content := []byte("SECRET_KEY=ABCDEFGHIJ1234567890\n")
	id := types.ComputeBlobID(content)
	assert.False(t, HasPendingRetry(wrapped, id))
	inner.enqueueOrBlacklist(retryJob{content: content, blobID: id, rule: retryPendingRule})
	assert.True(t, HasPendingRetry(wrapped, id))

	assert.False(t, HasPendingRetry(noRetryMatcher{inner}, id))
}

func TestIsolatedScansDoNotShareRetriesOrRanking(t *testing.T) {
	rules := []*types.Rule{
		{ID: "long", Pattern: `marker=(?P<token>[a-z]{6})`},
		{ID: "short", Pattern: `marker=(?P<token>[a-z]+)`},
	}
	for _, r := range rules {
		r.StructuralID = r.ComputeStructuralID()
	}
	m, err := New(Config{Rules: rules})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	input := []byte("marker=sample")
	id := types.ComputeBlobID(input)

	// A separate caller is still waiting to drain retries for this blob.
	engine := m.(*dedupMatcher).inner.(*filteringMatcher).inner
	engine.(interface{ enqueueOrBlacklist(retryJob) }).enqueueOrBlacklist(retryJob{
		content: input, blobID: id, rule: rules[0],
	})
	for _, want := range []string{"short", "long"} {
		t.Run(want, func(t *testing.T) {
			t.Parallel()
			session := &Session{}
			if want == "short" {
				session.CanValidate = func(rule string) bool { return rule == "short" }
			}
			for range 20 {
				hits, err := session.Match(m, input, id)
				require.NoError(t, err)
				require.Len(t, hits, 1)
				require.Equal(t, want, hits[0].RuleID)
				require.True(t, HasPendingRetry(m, id))
			}
		})
	}
}

func TestRetryLimitSpansBlobsButNotRequests(t *testing.T) {
	m, err := New(Config{Rules: []*types.Rule{retryPendingRule}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	engine := m.(*dedupMatcher).inner.(*filteringMatcher).inner.(interface{ isolated(*Session) Matcher })
	for range 2 {
		session := &Session{}
		for i := range retryBlacklistThreshold + 1 {
			const first = "SECRET_KEY=ABCDEFGHIJ1234567890\n"
			input := []byte(first + "SECRET_KEY=1234567890ABCDEFGHIJ\n")
			input = append(input, byte('a'+i))
			id := types.ComputeBlobID(input)
			worker := engine.isolated(session)
			// Simulate a timeout after the first hit. The retry replays
			// the full blob, including the hit that was already emitted.
			partial, err := worker.MatchWithBlobID(input[:len(first)], id)
			require.NoError(t, err)
			require.Len(t, partial, 1)
			worker.(interface{ enqueueOrBlacklist(retryJob) }).enqueueOrBlacklist(retryJob{
				content: input, blobID: id, rule: retryPendingRule,
			})
			hits, err := mergeRetries(worker, id, partial)
			require.NoError(t, err)
			if i < retryBlacklistThreshold-1 {
				require.Len(t, hits, 2)
				require.Equal(t, id, hits[1].BlobID)
				require.Equal(t, "1234567890ABCDEFGHIJ", string(hits[1].Groups[0]))
			} else {
				require.Len(t, hits, 1)
			}
			require.Equal(t, partial[0], hits[0])
			require.False(t, HasPendingRetry(worker, id))
		}
	}
}
