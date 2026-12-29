//go:build !wasm

package matcher

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/titus/pkg/rule"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

const pairedRule = `rules:
  - id: test.pair.1
    name: Pair
    pattern: 'PAIR:(?:(?P<key_id>[A-Z0-9]+):)?(?P<secret_key>[A-Za-z0-9]+);'
    secret_group: secret_key
    base_score: 60
    pattern_requirements:
`

func TestTargetedRequirements(t *testing.T) {
	r, err := rule.NewLoader().LoadRule([]byte(pairedRule + `      ignore_if_contains: {capture: key_id, values: [EXAMPLE]}
      min_digits: {capture: key_id, value: 2}
      min_lowercase: 2
      ignore_if_matches: {capture: secret_key, value: 'demo[0-9]+'}
`))
	require.NoError(t, err)
	data, err := json.Marshal(r)
	require.NoError(t, err)
	var roundTrip types.Rule
	require.NoError(t, json.Unmarshal(data, &roundTrip))
	for _, def := range []*types.Rule{r, &roundTrip} {
		m, err := New(Config{Rules: []*types.Rule{def}})
		require.NoError(t, err)
		defer m.Close()
		for _, tc := range []struct {
			text string
			want int
		}{
			{"PAIR:EXAMPLE11:hi9MY83BFf5D;", 0}, // high-entropy secret cannot hide the placeholder ID
			{"PAIR:AB11:hiEXAMPLE;", 1},
			{"PAIR:AB1:hi123;", 0},
			{"PAIR:AB11:UPPER;", 0},
			{"PAIR:AB11:demo333;", 0},
			{"PAIR:hi123;", 0}, // absent explicitly targeted capture
		} {
			hits, err := m.Match([]byte(tc.text))
			require.NoError(t, err)
			require.Len(t, hits, tc.want, tc.text)
			if tc.want > 0 {
				require.Equal(t, "hiEXAMPLE", string(SecretCapture(hits[0], def.SecretGroup)))
			}
		}
	}
}

func TestBadRequirementTargetFailsAtLoad(t *testing.T) {
	for _, bad := range []string{
		"min_digits: {capture: missing, value: 1}",
		"min_digits: {capture: '1', value: 1}",
		"min_digits: {capture: key_id, values: [1]}",
		"ignore_if_contains: {capture: key_id, values: [a], typo: b}",
		"ignore_if_contains: {values: [a]}",
		"ignore_if_matches: {capture: key_id, value: '['}",
		"ignore_if_matches: {capture: missing, value: ''}",
	} {
		_, err := rule.NewLoader().LoadRule([]byte(pairedRule + "      " + bad + "\n"))
		require.Error(t, err, bad)
	}
}
