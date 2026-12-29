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
		"min_digits: {capture: KEY_ID, value: 1}",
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

func TestTargetedExclusionRequiresParticipation(t *testing.T) {
	r, err := rule.NewLoader().LoadRule([]byte(pairedRule + "      ignore_if_equals: {capture: key_id, values: [DEMO]}\n"))
	require.NoError(t, err)
	m, err := New(Config{Rules: []*types.Rule{r}})
	require.NoError(t, err)
	defer m.Close()
	hits, err := m.Match([]byte("PAIR:abc; PAIR:DEMO:abc; PAIR:OK:DEMO;"))
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "OK", string(hits[0].NamedGroups["key_id"]))
}

func TestTargetedSpecialCharactersAndChecksum(t *testing.T) {
	r, err := rule.NewLoader().LoadRule([]byte(`rules:
  - id: test.card
    pattern: '(?P<number>[0-9-]+):(?P<token>[a-z]+)'
    base_score: 50
    pattern_requirements:
      luhn: {capture: number, value: true}
      min_special_chars: {capture: number, value: 1}
      special_chars: '-'
`))
	require.NoError(t, err)
	m, err := New(Config{Rules: []*types.Rule{r}})
	require.NoError(t, err)
	defer m.Close()
	hits, err := m.Match([]byte("4111-1111-1111-1111:valid 4111111111111111:plain 4111-1111-1111-1112:invalid"))
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "valid", string(hits[0].NamedGroups["token"]))
}

func TestTargetedPEMDigestChecksOnlySelectedBlock(t *testing.T) {
	r, err := rule.NewLoader().LoadRule([]byte(`rules:
  - id: test.pem
    pattern: '(?P<token>[a-z]+):(?P<block>-----BEGIN TEST-----\n[a-zA-Z]+\n-----END TEST-----)'
    base_score: 50
    pattern_requirements:
      ignore_if_pem_sha256: {capture: block, value: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad}
`))
	require.NoError(t, err)
	m, err := New(Config{Rules: []*types.Rule{r}})
	require.NoError(t, err)
	defer m.Close()
	hits, err := m.Match([]byte("known:-----BEGIN TEST-----\nYWJj\n-----END TEST-----\nother:-----BEGIN TEST-----\nYWJk\n-----END TEST-----"))
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "other", string(hits[0].NamedGroups["token"]))
}
