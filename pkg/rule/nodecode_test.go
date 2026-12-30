package rule

import (
	"testing"

	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nodecodeFakeKey is a clearly synthetic Nodecode key: the real "sk-nc-"
// prefix followed by a body that is obviously not a credential.
const nodecodeFakeKey = "sk-nc-TEST-ONLY-000011112222333344445555"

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
	assert.Equal(t, 70, r.BaseScore)
	assert.Contains(t, r.Categories, "api")
	assert.Contains(t, r.Categories, "secret")
	assert.InDelta(t, 3.5, r.MinEntropy, 0.0001)

	// The rule documents the provider it validates against.
	assert.Contains(t, r.References, "https://nodecode.ai/cyber")
	assert.Contains(t, r.References, "https://nodecode.ai/docs/cyber")
}

func TestNodecodeRule_DetectsKeyShapes(t *testing.T) {
	m, err := matcher.NewPortableRegexp([]*types.Rule{loadNodecodeRule(t)}, 0, nil)
	require.NoError(t, err)

	cases := []struct {
		name   string
		input  string
		expect bool
	}{
		{"bare key", nodecodeFakeKey, true},
		{"bearer header", "Authorization: Bearer " + nodecodeFakeKey, true},
		{"env assignment", "NODECODE_API_KEY=" + nodecodeFakeKey, true},
		{"quoted config", `api_key = "` + nodecodeFakeKey + `"`, true},
		{"prefix only", "NODECODE_API_KEY=sk-nc-", false},
		{"body below minimum length", "NODECODE_API_KEY=sk-nc-short", false},
		{"placeholder", "NODECODE_API_KEY=sk-nc-REPLACE_WITH_YOUR_KEY", false},
		{"unrelated token", "ghp_0000111122223333444455556666777788889999", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches, err := m.Match([]byte(tc.input))
			require.NoError(t, err)

			if !tc.expect {
				assert.Empty(t, matches, "unexpected match for %q", tc.input)
				return
			}
			require.NotEmpty(t, matches, "expected a match for %q", tc.input)
			require.NotEmpty(t, matches[0].NamedGroups)
			assert.Equal(t, nodecodeFakeKey, string(matches[0].NamedGroups["key"]),
				"the named group must capture exactly the key, with no surrounding text")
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
	assert.Contains(t, def.RuleIDs, "kingfisher.nodecode.1",
		"Nodecode keys should be detected by the default (high-precision) ruleset")
}
