package matcher

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestMatchCursorByteOffset(t *testing.T) {
	cursor := matchCursor{content: []byte("aé中🎲\xffz")}
	for _, step := range []struct{ pos, want int }{
		{0, 0}, {2, 3}, {2, 3}, {4, 10}, {5, 11}, {6, 12}, {1, 1}, {3, 6},
	} {
		require.Equal(t, step.want, cursor.byteOffset(step.pos), "rune %d", step.pos)
	}
}

func TestRepeatedMatchByteOffsets(t *testing.T) {
	m, err := New(Config{Rules: []*types.Rule{{ID: "marker", Pattern: `(marker[0-9]+)`}}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	// Exercise both sides of the portable matcher's parallel threshold.
	for _, padding := range []int{0, 16 << 10} {
		content := []byte("π marker1\xff" + strings.Repeat("x", padding) + "中 marker22 🎲 marker333")
		matches, err := m.Match(content)
		require.NoError(t, err)
		require.Len(t, matches, 3)
		var found []string
		for _, match := range matches {
			text := match.Snippet.Matching
			found = append(found, string(text))
			off := match.Location.Offset
			require.Equal(t, int64(bytes.Index(content, text)), off.Start)
			require.Equal(t, off.Start+int64(len(text)), off.End)
		}
		require.ElementsMatch(t, []string{"marker1", "marker22", "marker333"}, found)
	}
}

func BenchmarkDenseMatchOffsets(b *testing.B) {
	m, err := New(Config{Rules: []*types.Rule{{ID: "marker", Pattern: `(marker[0-9]+)`}}})
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, m.Close()) })
	padding := strings.Repeat("x", 113) // 128 bytes per line
	for _, n := range []int{512, 4096} {
		b.Run(fmt.Sprintf("%d-matches", n), func(b *testing.B) {
			var content bytes.Buffer
			for i := range n {
				fmt.Fprintf(&content, "π marker%04d %s\n", i, padding)
			}
			b.SetBytes(int64(content.Len()))
			b.ReportAllocs()
			for b.Loop() {
				matches, err := m.Match(content.Bytes())
				if err != nil || len(matches) != n {
					b.Fatalf("got %d matches, want %d, err=%v", len(matches), n, err)
				}
			}
		})
	}
}
