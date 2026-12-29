//go:build !wasm

package matcher

import (
	"bytes"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestPortableNoHitsRemainAnEmptyArray(t *testing.T) {
	m, err := NewPortableRegexp([]*types.Rule{{ID: "marker", Pattern: "marker"}}, 0, nil)
	require.NoError(t, err)
	for _, size := range []int{parallelThreshold - 1, parallelThreshold, defaultMaxChunkSize + 1} {
		hits, err := m.Match(bytes.Repeat([]byte{'x'}, size))
		require.NoError(t, err)
		require.Equal(t, []*types.Match{}, hits, "size %d", size)
	}
}

func TestPortableWindowsMatchWholeBlob(t *testing.T) {
	// No line breaks near either seam. Put a multibyte character across a
	// cut, and a malformed sequence before it, to exercise byte offsets.
	const seam = defaultMaxChunkSize - defaultMaxOverlapBytes
	blob := bytes.Repeat([]byte{'x'}, defaultMaxChunkSize+1024)
	copy(blob, "a\n\xffMARK-alpha!")
	copy(blob[seam-3:], "MARK-bravo!MARK-charlie!")
	copy(blob[defaultMaxChunkSize-6:], "MARK-\u754cDelta!")
	copy(blob[len(blob)-11:], "MARK-omega!")
	rules := []*types.Rule{
		{ID: "text", Pattern: `MARK-(?P<token>[a-zA-Z\p{Han}]+)(?=!)`},
		{ID: "edge", Pattern: `\Ax|x\z`},
		{ID: "behind", Pattern: `(?<=MAR)K-bravo`},
		{ID: "suffix", Pattern: `MARK-bravo|K-bravo`},
	}
	for _, r := range rules {
		r.StructuralID = r.ComputeStructuralID()
	}
	m, err := NewPortableRegexp(rules, 2, nil)
	require.NoError(t, err)
	id := types.ComputeBlobID(blob)
	want, err := m.matchSequential(blob, id)
	require.NoError(t, err)
	require.Len(t, want, 7)
	got, err := m.MatchWithBlobID(blob, id)
	require.NoError(t, err)
	require.ElementsMatch(t, want, got)
}

func TestPortableWindowsPreserveSearchOrigin(t *testing.T) {
	const seam = defaultMaxChunkSize - defaultMaxOverlapBytes
	blob := bytes.Repeat([]byte{'-'}, defaultMaxChunkSize+1024)
	copy(blob[seam-1:], "Axx Bxx")
	rules := []*types.Rule{
		{ID: "no-restart", Pattern: `\Gx`},
		{ID: "continued", Pattern: `A|\Gx`},
		{ID: "alternate", Pattern: `B|\Gx`},
	}
	for _, r := range rules {
		r.StructuralID = r.ComputeStructuralID()
	}
	m, err := NewPortableRegexp(rules, 0, nil)
	require.NoError(t, err)
	id := types.ComputeBlobID(blob)
	want, err := m.matchSequential(blob, id)
	require.NoError(t, err)
	require.Len(t, want, 6)
	got, err := m.MatchWithBlobID(blob, id)
	require.NoError(t, err)
	require.ElementsMatch(t, want, got)
}

func TestPortableRetryWindowOwnsOnlyItsStarts(t *testing.T) {
	rule := &types.Rule{ID: "pair", Pattern: `ab`}
	m, err := NewPortableRegexp([]*types.Rule{rule}, 0, nil)
	require.NoError(t, err)
	blob := []byte("prefix\n  abababab")
	id := types.ComputeBlobID(blob)
	m.enqueue(retryJob{rule: rule, content: blob[9:], blobID: id, start: 9, origin: types.SourcePoint{Line: 2, Column: 3}, from: 2, until: 6})
	got, err := m.DrainTimedOut()
	require.NoError(t, err)
	require.Len(t, got, 2)
	for i, hit := range got {
		require.Equal(t, int64(11+2*i), hit.Location.Offset.Start)
		require.Equal(t, types.SourcePoint{Line: 2, Column: 5 + 2*i}, hit.Location.Source.Start)
		require.Equal(t, hit.ComputeStructuralID(rule.StructuralID), hit.StructuralID)
	}
}

func TestPortableRetryDoesNotRestartSearchAnchor(t *testing.T) {
	r := &types.Rule{ID: "chain", Pattern: `B|\Gx|\\G`}
	m, err := NewPortableRegexp([]*types.Rule{r}, 0, nil)
	require.NoError(t, err)
	input := []byte(`_xx Bxx \G`)
	m.enqueue(retryJob{rule: r, content: input, blobID: types.ComputeBlobID(input), from: 1, detached: true})
	got, err := m.DrainTimedOut()
	require.NoError(t, err)
	var starts []int64
	for _, hit := range got {
		starts = append(starts, hit.Location.Offset.Start)
	}
	require.Equal(t, []int64{4, 5, 6, 8}, starts)
}
