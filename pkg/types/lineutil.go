package types

import (
	"bytes"
	"cmp"
	"slices"
)

// ComputeLineColumn computes line and column numbers from a byte offset in content.
// Lines and columns are 1-indexed (first line is 1, first column is 1).
func ComputeLineColumn(content []byte, byteOffset int) (line, column int) {
	end := min(max(byteOffset, 0), len(content))
	p := SourcePoint{Line: 1, Column: 1}.advance(content[:end])
	return p.Line, p.Column
}

func (p SourcePoint) advance(text []byte) SourcePoint {
	if lines := bytes.Count(text, []byte{'\n'}); lines > 0 {
		p.Line += lines
		p.Column = len(text) - bytes.LastIndexByte(text, '\n')
	} else {
		p.Column += len(text)
	}
	return p
}

// PopulateSourcePositions fills 1-based byte columns and lines for a single
// blob. Ordered, disjoint spans need one forward pass and no scratch space.
func PopulateSourcePositions(content []byte, matches []*Match) {
	pos := 0
	point := SourcePoint{Line: 1, Column: 1}
	advance := func(offset int64) SourcePoint {
		end := int(min(max(offset, 0), int64(len(content))))
		point = point.advance(content[pos:end])
		pos = end
		return point
	}
	for i, m := range matches {
		span := m.Location.Offset
		if span.Start < int64(pos) || span.End < span.Start {
			// For nested or unordered matches, sort the remaining endpoints,
			// not the results. Restart once rather than once per overlap.
			type endpoint struct {
				offset int64
				dest   *SourcePoint
			}
			points := make([]endpoint, 0, 2*(len(matches)-i))
			for _, rest := range matches[i:] {
				loc := &rest.Location
				points = append(points, endpoint{loc.Offset.Start, &loc.Source.Start}, endpoint{loc.Offset.End, &loc.Source.End})
			}
			slices.SortFunc(points, func(a, b endpoint) int { return cmp.Compare(a.offset, b.offset) })
			pos, point = 0, SourcePoint{Line: 1, Column: 1}
			for _, p := range points {
				*p.dest = advance(p.offset)
			}
			return
		}
		m.Location.Source.Start = advance(span.Start)
		m.Location.Source.End = advance(span.End)
	}
}
