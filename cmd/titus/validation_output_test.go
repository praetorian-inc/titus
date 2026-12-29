//go:build !wasm

package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
	"github.com/stretchr/testify/require"
)

func TestValidationReasonInScanAndAnalyzeJSON(t *testing.T) {
	engine := validator.NewDefaultEngine(1)
	for _, tc := range []struct{ rule, group, reason string }{
		{"np.aws.1", "key_id", "missing_input"},
		{"np.jamf.1", "token", "manual_validation"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			s, err := store.New(store.Config{Path: filepath.Join(t.TempDir(), "test.db")})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			input := []byte("synthetic")
			m := &types.Match{BlobID: types.ComputeBlobID(input), StructuralID: "match", RuleID: tc.rule,
				Groups: [][]byte{input}, NamedGroups: map[string][]byte{tc.group: input}}
			m.ValidationResult, err = engine.ValidateMatch(t.Context(), m)
			require.NoError(t, err)
			require.NoError(t, s.AddRule(&types.Rule{ID: tc.rule, Name: "test", StructuralID: "rule"}))
			require.NoError(t, s.AddBlob(m.BlobID, int64(len(input))))
			require.NoError(t, s.AddMatch(m))
			matches, err := s.GetAllMatches()
			require.NoError(t, err)
			cmd, buf := newAnalyzeCmd()
			require.NoError(t, outputMatches(cmd, s, matches))
			var scan []struct {
				Result types.ValidationResult `json:"validation_result"`
			}
			require.NoError(t, json.Unmarshal(buf.Bytes(), &scan))
			require.Len(t, scan, 1)
			require.Equal(t, tc.reason, scan[0].Result.Details["reason"])

			buf.Reset()
			finding := &types.Finding{RuleID: tc.rule, Groups: m.Groups}
			require.NoError(t, outputAnalyzeJSON(cmd, []analyzedFinding{{finding: finding, validation: m.ValidationResult}}, nil))
			var analyze struct {
				Findings []struct {
					Validation types.ValidationResult `json:"validation"`
				} `json:"findings"`
			}
			require.NoError(t, json.Unmarshal(buf.Bytes(), &analyze))
			require.Len(t, analyze.Findings, 1)
			require.Equal(t, tc.reason, analyze.Findings[0].Validation.Details["reason"])
		})
	}
}
