package rule

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestBuiltinRulesBelongToARuleset guards against shipping a rule that no
// built-in ruleset references. Rulesets are explicit allowlists, so a rule
// missing from all of them is listed by `titus rules list` but never runs in
// a default scan, which silently drops its findings.
//
// Rules that are deliberately excluded from every ruleset (reachable only via
// --ruleset all) must be listed in intentionallyUnassigned with a reason.
func TestBuiltinRulesBelongToARuleset(t *testing.T) {
	intentionallyUnassigned := map[string]string{}

	loader := NewLoader()
	rules, err := loader.LoadBuiltinRules()
	require.NoError(t, err)
	rulesets, err := loader.LoadBuiltinRulesets()
	require.NoError(t, err)
	require.NotNil(t, FindRuleset(rulesets, "default"), "default ruleset should exist")

	assigned := make(map[string]bool)
	for _, rs := range rulesets {
		for _, id := range rs.RuleIDs {
			assigned[id] = true
		}
	}

	var missing []string
	for _, r := range rules {
		if assigned[r.ID] {
			continue
		}
		if _, ok := intentionallyUnassigned[r.ID]; ok {
			continue
		}
		missing = append(missing, r.ID)
	}
	sort.Strings(missing)

	require.Empty(t, missing,
		"rules not referenced by any built-in ruleset (add them to pkg/rule/rulesets/default.yml, "+
			"np.assets.yml or np.hashes.yml); they never run unless --ruleset all is used")
}
