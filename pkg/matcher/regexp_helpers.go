package matcher

import (
	"unicode/utf8"

	"github.com/dlclark/regexp2"
	"github.com/praetorian-inc/titus/pkg/types"
)

// A matchCursor belongs to one rule on one input. regexp2 returns rune
// indices in match order, so each byte only needs to be decoded once.
type matchCursor struct {
	content          []byte
	runePos, bytePos int
}

func (c *matchCursor) byteOffset(pos int) int {
	if pos < c.runePos {
		c.runePos, c.bytePos = 0, 0
	}
	for c.runePos < pos && c.bytePos < len(c.content) {
		_, size := utf8.DecodeRune(c.content[c.bytePos:])
		c.bytePos += size
		c.runePos++
	}
	return c.bytePos
}

// extractCaptureGroups extracts positional capture groups from a regexp2 match.
func extractCaptureGroups(match *regexp2.Match) [][]byte {
	var groups [][]byte
	matchGroups := match.Groups()
	for i := 1; i < len(matchGroups); i++ {
		group := matchGroups[i]
		if len(group.Captures) > 0 {
			capture := group.Captures[0]
			groups = append(groups, []byte(capture.String()))
		}
	}
	return groups
}

// extractNamedGroups extracts named capture groups from a regexp2 match.
func extractNamedGroups(match *regexp2.Match, groupNames []string) map[string][]byte {
	namedGroups := make(map[string][]byte)
	for _, name := range groupNames {
		// Skip numbered groups (they show up as "0", "1", etc.)
		if name == "" || (len(name) > 0 && name[0] >= '0' && name[0] <= '9') {
			continue
		}
		group := match.GroupByName(name)
		if group != nil && len(group.Captures) > 0 {
			namedGroups[name] = []byte(group.Captures[0].String())
		}
	}
	return namedGroups
}

func (c *matchCursor) buildMatch(
	blobID types.BlobID,
	rule *types.Rule,
	match *regexp2.Match,
	groupNames []string,
	contextLines int,
) *types.Match {
	start := c.byteOffset(match.Index)
	end := c.byteOffset(match.Index + match.Length)
	groups := extractCaptureGroups(match)
	namedGroups := extractNamedGroups(match, groupNames)

	var before, after []byte
	if contextLines > 0 {
		before, after = ExtractContext(c.content, start, end, contextLines)
	}

	result := &types.Match{
		BlobID:   blobID,
		RuleID:   rule.ID,
		RuleName: rule.Name,
		Location: types.Location{
			Offset: types.OffsetSpan{
				Start: int64(start),
				End:   int64(end),
			},
		},
		Groups:      groups,
		NamedGroups: namedGroups,
		Snippet: types.Snippet{
			Before:   before,
			Matching: []byte(match.String()),
			After:    after,
		},
	}

	// Compute structural ID for deduplication
	result.StructuralID = result.ComputeStructuralID(rule.StructuralID)

	// Compute finding ID for content-based deduplication (NoseyParker-compatible)
	result.FindingID = types.ComputeFindingID(rule.StructuralID, groups)

	return result
}
