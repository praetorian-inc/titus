//go:build !wasm

package matcher

import (
	"bytes"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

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
	}
	for _, r := range rules {
		r.StructuralID = r.ComputeStructuralID()
	}
	m, err := NewPortableRegexp(rules, 2, nil)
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
