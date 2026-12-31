package rule

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// aiapiFakeKey is a made-up string in the shape of an AI API (aiapi.network)
// key. Never a real credential.
const aiapiFakeKey = "aiapi_0123456789abcdefghijklmnopqrstuvwxyz0123"

func TestAIAPINetworkRule(t *testing.T) {
	loader := NewLoader()
	rules, err := loader.LoadBuiltinRules()
	require.NoError(t, err)

	var rule *types.Rule
	for _, r := range rules {
		if r.ID == "titus.aiapinetwork.1" {
			rule = r
		}
	}
	require.NotNil(t, rule, "titus.aiapinetwork.1 is missing from the built-in rule set")

	rulesets, err := loader.LoadBuiltinRulesets()
	require.NoError(t, err)
	for _, rs := range rulesets {
		if rs.ID == "default" {
			assert.Contains(t, rs.RuleIDs, rule.ID)
		}
	}

	m, err := matcher.NewPortableRegexp([]*types.Rule{rule}, 0, nil)
	require.NoError(t, err)

	cases := []struct {
		name   string
		input  string
		expect bool
	}{
		{"bearer header", "Authorization: Bearer " + aiapiFakeKey, true},
		{"env assignment", "AI_API_KEY=" + aiapiFakeKey, true},
		{"placeholder", "AI_API_KEY=aiapi_...", false},
		{"too short", "AI_API_KEY=aiapi_short", false},
		{"too long", "AI_API_KEY=" + aiapiFakeKey + "x", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches, err := m.Match([]byte(tc.input))
			require.NoError(t, err)
			if !tc.expect {
				assert.Empty(t, matches)
				return
			}
			require.Len(t, matches, 1)
			assert.Equal(t, aiapiFakeKey, string(matches[0].NamedGroups["key"]))
		})
	}
}
