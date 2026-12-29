package matcher

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/rule"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two tokens separated by a single character must both be reported.
//
// These rules require that the token does not continue a longer base64url
// run. That boundary must be zero-width on both sides (lookbehind, \b). A
// consuming delimiter on the right swallows the only separator and leaves the
// second token with no left delimiter. A consuming delimiter on the left makes
// the second match start exactly where the first ended, which the Vectorscan
// match loop treats as a repeat and stops on. Either way the second token is
// silently dropped.
//
// TestRuleExamples_* cannot catch this: it only checks that each example
// matches at least once.
func TestBuiltinRules_AdjacentTokensSeparatedByOneCharBothMatch(t *testing.T) {
	// Synthetic values derived from each rule's own examples, varied so the
	// two tokens differ. Each satisfies the rule's min_entropy and
	// pattern_requirements.
	cases := []struct {
		ruleID     string
		tokA, tokB string
	}{
		{
			ruleID: "kingfisher.supabase.1",
			tokA:   "sbp_abcd1234efgh5678ijkl9012mnop3456qrst7890",
			tokB:   "sbp_wxyz1234efgh5678ijkl9012mnop3456qrst7891",
		},
		{
			ruleID: "kingfisher.posthog.1",
			tokA:   "phc_E123456789012345678901234567890123456789012",
			tokB:   "phc_F123456789012345678901234567890123456789013",
		},
		{
			ruleID: "kingfisher.voyageai.api_key",
			tokA:   "pa-r4yuCYCuPhNO-10Lu9aO7dR4jxUWlLmlUjm_NOVVdSs",
			tokB:   "pa-s4yuCYCuPhNO-10Lu9aO7dR4jxUWlLmlUjm_NOVVdSt",
		},
	}
	separators := []struct{ name, sep string }{
		{"space", " "},
		{"newline", "\n"},
		{"comma", ","},
	}

	all, err := rule.NewLoader().LoadBuiltinRules()
	require.NoError(t, err)
	byID := make(map[string]*types.Rule, len(all))
	for _, r := range all {
		byID[r.ID] = r
	}

	for _, tc := range cases {
		r, ok := byID[tc.ruleID]
		require.Truef(t, ok, "builtin rule %q not found", tc.ruleID)
		require.NotEqual(t, tc.tokA, tc.tokB)

		// New is the production pipeline: engine regex, then filterMatches
		// (entropy, pattern_requirements), then dedup.
		m, err := New(Config{Rules: []*types.Rule{r}})
		require.NoErrorf(t, err, "rule %q", tc.ruleID)

		for _, s := range separators {
			t.Run(tc.ruleID+"/"+s.name, func(t *testing.T) {
				input := tc.tokA + s.sep + tc.tokB
				ms, err := m.Match([]byte(input))
				require.NoError(t, err)

				var got []string
				for _, mt := range ms {
					if mt.RuleID == tc.ruleID {
						got = append(got, string(SecretCapture(mt, r.SecretGroup)))
					}
				}
				assert.ElementsMatchf(t, []string{tc.tokA, tc.tokB}, got,
					"input %q: want both tokens reported exactly once", input)
			})
		}
		require.NoError(t, m.Close())
	}
}
