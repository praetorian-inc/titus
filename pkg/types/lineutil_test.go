package types

import "testing"

func TestComputeLineColumn(t *testing.T) {
	tests := []struct {
		name       string
		content    []byte
		byteOffset int
		wantLine   int
		wantColumn int
	}{
		{
			name:       "empty content at offset 0",
			content:    []byte{},
			byteOffset: 0,
			wantLine:   1,
			wantColumn: 1,
		},
		{
			name:       "single line at offset 2",
			content:    []byte("hello"),
			byteOffset: 2,
			wantLine:   1,
			wantColumn: 3,
		},
		{
			name:       "multi-line at offset 7",
			content:    []byte("hello\nworld"),
			byteOffset: 7,
			wantLine:   2,
			wantColumn: 2,
		},
		{
			name:       "offset at newline",
			content:    []byte("hello\nworld"),
			byteOffset: 5,
			wantLine:   1,
			wantColumn: 6,
		},
		{
			name:       "offset beyond content length",
			content:    []byte("hello"),
			byteOffset: 100,
			wantLine:   1,
			wantColumn: 6,
		},
		{
			name:       "offset at start of second line",
			content:    []byte("hello\nworld"),
			byteOffset: 6,
			wantLine:   2,
			wantColumn: 1,
		},
		{
			name:       "multiple newlines",
			content:    []byte("line1\nline2\nline3"),
			byteOffset: 12,
			wantLine:   3,
			wantColumn: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotLine, gotColumn := ComputeLineColumn(tt.content, tt.byteOffset)
			if gotLine != tt.wantLine {
				t.Errorf("ComputeLineColumn() line = %v, want %v", gotLine, tt.wantLine)
			}
			if gotColumn != tt.wantColumn {
				t.Errorf("ComputeLineColumn() column = %v, want %v", gotColumn, tt.wantColumn)
			}
		})
	}
}

func TestPopulateSourcePositions(t *testing.T) {
	// Byte columns, not rune columns. CR counts as a byte; only LF ends a line.
	content := []byte("π\r\nab\xff\nz")
	cases := []struct {
		span OffsetSpan
		want SourceSpan
	}{
		{OffsetSpan{0, 2}, SourceSpan{SourcePoint{1, 1}, SourcePoint{1, 3}}},
		{OffsetSpan{2, 4}, SourceSpan{SourcePoint{1, 3}, SourcePoint{2, 1}}},
		{OffsetSpan{4, 9}, SourceSpan{SourcePoint{2, 1}, SourcePoint{3, 2}}},
		{OffsetSpan{6, 7}, SourceSpan{SourcePoint{2, 3}, SourcePoint{2, 4}}},
		{OffsetSpan{3, 3}, SourceSpan{SourcePoint{1, 4}, SourcePoint{1, 4}}},
		{OffsetSpan{-1, 50}, SourceSpan{SourcePoint{1, 1}, SourcePoint{3, 2}}},
	}
	var matches []*Match
	for _, tc := range cases {
		matches = append(matches, &Match{Location: Location{Offset: tc.span}})
	}
	PopulateSourcePositions(content, matches)
	for i, m := range matches {
		if m.Location.Offset != cases[i].span || m.Location.Source != cases[i].want {
			t.Errorf("match %d: got %+v, want %+v", i, m.Location, cases[i])
		}
	}
}

func BenchmarkPopulateSourcePositions(b *testing.B) {
	content := make([]byte, 512<<10)
	matches := make([]*Match, 4096)
	for i := range matches {
		start := int64(i * 128)
		content[start+127] = '\n'
		matches[i] = &Match{Location: Location{Offset: OffsetSpan{start, start + 10}}}
	}
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	for b.Loop() {
		PopulateSourcePositions(content, matches)
	}
}
