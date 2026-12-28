//go:build !wasm && cgo && vectorscan

package matcher

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVectorscan_HasPendingRetryTracksQueue: a blob is pending from the
// moment its job is queued until DrainTimedOut takes the queue.
func TestVectorscan_HasPendingRetryTracksQueue(t *testing.T) {
	m, err := NewVectorscan([]*types.Rule{retryPendingRule}, 0, nil)
	require.NoError(t, err)
	defer func() { _ = m.Close() }()

	content := []byte("SECRET_KEY=ABCDEFGHIJ1234567890\n")
	id := types.ComputeBlobID(content)
	assert.False(t, m.HasPendingRetry(id))
	m.enqueueOrBlacklist(retryJob{content: content, blobID: id, rule: retryPendingRule})
	assert.True(t, m.HasPendingRetry(id))

	_, err = m.DrainTimedOut()
	require.NoError(t, err)
	assert.False(t, m.HasPendingRetry(id))
}

func TestVectorscan_RetryOverlappingChunksPreservesAbsoluteLocations(t *testing.T) {
	m, err := NewVectorscan([]*types.Rule{retryPendingRule}, 0, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })

	const prefix = "first\nπ-"
	const key = "SECRET_KEY=ABCDEFGHIJ1234567890"
	content := []byte(prefix + key + " " + key + "\n" + key)
	id := types.ComputeBlobID(content)
	// The first hit overlaps, the second is on the same partial line, and
	// the third starts on the following line of the second chunk.
	m.queueChunkRetry(content[:len(prefix)+len(key)], nil, id, retryPendingRule)
	m.queueChunkRetry(content[len(prefix):], content[:len(prefix)], id, retryPendingRule)
	matches, err := m.DrainTimedOut()
	require.NoError(t, err)
	require.Len(t, matches, 3)
	for i, match := range matches {
		start := len(prefix) + i*(len(key)+1)
		end := start + len(key)
		require.Equal(t, types.OffsetSpan{Start: int64(start), End: int64(end)}, match.Location.Offset)
		assert.Equal(t, match.ComputeStructuralID(retryPendingRule.StructuralID), match.StructuralID)
		for off, point := range map[int]types.SourcePoint{start: match.Location.Source.Start, end: match.Location.Source.End} {
			line, col := types.ComputeLineColumn(content, off)
			assert.Equal(t, types.SourcePoint{Line: line, Column: col}, point)
		}
	}
}
