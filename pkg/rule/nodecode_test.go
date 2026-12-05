package rule

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic 49-char sk-nc- key (43 base64url chars, high entropy, not a real key).
const nodecodeFakeKey = "sk-nc-4mZ9vT2kL8nR3pW6xY1bC5dQ7fH0jK2sA9wE3uI6oP1"

// Synthetic 49-char sk-nc- key ending in a dash to verify trailing boundary handling.
const nodecodeFakeKeyTrailingDash = "sk-nc-4mZ9vT2kL8nR3pW6xY1bC5dQ7fH0jK2sA9wE3uI6oP-"

func loadNodecodeRule(t *testing.T) *types.Rule {
	t.Helper()
	rules, err := NewLoader().LoadBuiltinRules()
	require.NoError(t, err)

	for _, r := range rules {
		if r.ID == "kingfisher.nodecode.1" {
			return r
		}
	}
	t.Fatal("kingfisher.nodecode.1 is missing from the built-in rule set")
	return nil
}

func TestNodecodeRule_Metadata(t *testing.T) {
	r := loadNodecodeRule(t)

	assert.Equal(t, "Nodecode API Key", r.Name)
	assert.Equal(t, 60, r.BaseScore)
	assert.Contains(t, r.Categories, "api")
	assert.Contains(t, r.Categories, "secret")
	assert.InDelta(t, 3.5, r.MinEntropy, 0.0001)
	assert.Contains(t, r.References, "https://nodecode.ai/docs/cyber")
}

func TestNodecodeRule_DetectsKeyShapes(t *testing.T) {
	m, err := matcher.NewPortableRegexp([]*types.Rule{loadNodecodeRule(t)}, 0, nil)
	require.NoError(t, err)

	cases := []struct {
		name   string
		input  string
		expect string
	}{
		{"bare key", nodecodeFakeKey, nodecodeFakeKey},
		{"env assignment", "NODECODE_API_KEY=" + nodecodeFakeKey, nodecodeFakeKey},
		{"bearer header", "Authorization: Bearer " + nodecodeFakeKey + "\n", nodecodeFakeKey},
		{"json field", `{"apiKey":"` + nodecodeFakeKey + `"}`, nodecodeFakeKey},
		{"trailing dash in base64url body", `NODECODE_API_KEY="` + nodecodeFakeKeyTrailingDash + `"`, nodecodeFakeKeyTrailingDash},
		{"prefix only", "NODECODE_API_KEY=sk-nc-", ""},
		{"too short", "NODECODE_API_KEY=sk-nc-short", ""},
		{"placeholder", "NODECODE_API_KEY=sk-nc-YOUR_KEY_HERE", ""},
		{"low entropy", "NODECODE_API_KEY=sk-nc-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ""},
		{"44 chars after prefix (overlong)", "NODECODE_API_KEY=" + nodecodeFakeKey + "X", ""},
		{"42 chars after prefix (short)", "NODECODE_API_KEY=" + nodecodeFakeKey[:len(nodecodeFakeKey)-1], ""},
		{"unrelated prefix", "ORCAROUTER_API_KEY=sk-orca-4mZ9vT2kL8nR3pW6xY1bC5dQ7fH0jK2sA9wE3uI6oP1", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches, err := m.Match([]byte(tc.input))
			require.NoError(t, err)

			if tc.expect == "" {
				assert.Empty(t, matches, "unexpected match for %q", tc.input)
				return
			}
			require.Len(t, matches, 1, "expected 1 match for %q", tc.input)
			assert.Equal(t, "kingfisher.nodecode.1", matches[0].RuleID)
			assert.Equal(t, tc.expect, string(matches[0].NamedGroups["key"]))
		})
	}
}

func TestNodecodeRule_IncludedInDefaultRuleset(t *testing.T) {
	rulesets, err := NewLoader().LoadBuiltinRulesets()
	require.NoError(t, err)

	var def *types.Ruleset
	for _, rs := range rulesets {
		if rs.ID == "default" {
			def = rs
			break
		}
	}
	require.NotNil(t, def, "default ruleset must exist")
	assert.Contains(t, def.RuleIDs, "kingfisher.nodecode.1")
}
