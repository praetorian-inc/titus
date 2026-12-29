package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
	"github.com/stretchr/testify/require"
)

func markerCore(t *testing.T) *scanner.Core {
	t.Helper()
	r := &types.Rule{ID: "local.marker", Pattern: `marker=(?P<secret>[a-z]+)`, BaseScore: 73}
	r.StructuralID = r.ComputeStructuralID()
	core, err := scanner.NewCoreWithRules([]*types.Rule{r}, nil, nil)
	require.NoError(t, err)
	t.Cleanup(core.Close)
	return core
}

func runRequests(t *testing.T, engine *validator.Engine, requests string) []Response {
	t.Helper()
	var out bytes.Buffer
	s := NewServer(markerCore(t), strings.NewReader(requests), &out)
	s.SetValidator(engine)
	require.NoError(t, s.Run(context.Background()))
	dec := json.NewDecoder(&out)
	var replies []Response
	for dec.More() {
		var reply Response
		require.NoError(t, dec.Decode(&reply))
		replies = append(replies, reply)
	}
	require.NotEmpty(t, replies)
	require.Equal(t, "ready", replies[0].Type)
	return replies[1:]
}

func TestServeVerdictsAndScoresAreRequestLocal(t *testing.T) {
	// Same credential every time; the provider revokes and re-enables it.
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer sample" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if calls.Add(1)%2 == 0 {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer provider.Close()
	v := validator.NewHTTPValidator(validator.ValidatorDef{
		Name: "local", RuleIDs: []string{"local.marker"},
		HTTP: validator.HTTPDef{
			URL: provider.URL, Method: "GET", Auth: validator.AuthDef{Type: "bearer", SecretGroup: "secret"},
			SuccessCodes: []int{200}, FailureCodes: []int{401},
		},
	}, provider.Client())
	responses := runRequests(t, validator.NewEngine(1, v), `
{"type":"scan","payload":{"content":"a\nb\nc\nmarker=sample\nd\ne\nf\na\nb\nc\nmarker=sample\nd\ne\nf\nother endpoint\nmarker=sample","source":"A","validate":true,"score":true,"accessibility":"private"}}
{"type":"scan","payload":{"content":"marker=sample","source":"B"}}
{"type":"scan_batch","payload":{"items":[{"content":"marker=sample","source":"B"},{"content":"clean"},{"content":"marker=sample","source":"A"}],"validate":true,"score":true}}
{"type":"validate","payload":{"rule_id":"local.marker","secret":"sample"}}
{"type":"validate","payload":{"rule_id":"local.marker","secret":"sample"}}
`)
	require.Len(t, responses, 5)
	for _, r := range responses {
		require.True(t, r.Success, r.Error)
	}
	var a scanner.ScanResult
	require.NoError(t, json.Unmarshal(responses[0].Data, &a))
	require.Len(t, a.Matches, 3)
	require.Len(t, a.Scores, 1)
	for i, want := range []types.ValidationStatus{types.StatusValid, types.StatusValid, types.StatusInvalid} {
		hit := a.Matches[i]
		require.NotNil(t, hit.ValidationResult)
		require.Equal(t, want, hit.ValidationResult.Status)
		require.NotNil(t, a.Scores[hit.FindingID])
		require.Equal(t, 48, a.Scores[hit.FindingID].Final)
	}
	require.NotContains(t, string(responses[1].Data), `"scores"`)
	require.NotContains(t, string(responses[1].Data), `"validation_result"`)
	var batch scanner.BatchScanResult
	require.NoError(t, json.Unmarshal(responses[2].Data, &batch))
	require.Equal(t, 2, batch.Total)
	require.Len(t, batch.Results, 3)
	require.Empty(t, batch.Results[1].Matches)
	for i, want := range map[int]types.ValidationStatus{0: types.StatusValid, 2: types.StatusInvalid} {
		r := batch.Results[i]
		require.Len(t, r.Matches, 1)
		hit := r.Matches[0]
		require.NotNil(t, hit.ValidationResult)
		require.Equal(t, want, hit.ValidationResult.Status)
		require.NotNil(t, r.Scores[hit.FindingID])
		require.Equal(t, 73, r.Scores[hit.FindingID].Final)
	}
	for i, want := range []string{"valid", "invalid"} {
		var verdict ValidateResult
		require.NoError(t, json.Unmarshal(responses[3+i].Data, &verdict))
		require.Equal(t, want, verdict.Status)
	}
	require.Equal(t, int32(6), calls.Load())
}

func TestServeInvalidOptionsDoNotPoisonFollowingScans(t *testing.T) {
	responses := runRequests(t, nil, `
{"type":"scan_batch","payload":{"validate":true,"items":[]}}
{"type":"scan_path","payload":{"path":".","score":true,"accessibility":"auto"}}
{"type":"scan","payload":{"content":"marker=sample","score":true}}
`)
	require.Len(t, responses, 3)
	require.False(t, responses[0].Success)
	require.Contains(t, responses[0].Error, "validator")
	require.False(t, responses[1].Success)
	require.Contains(t, responses[1].Error, "accessibility")
	require.True(t, responses[2].Success)
	require.Contains(t, string(responses[2].Data), `"Final":73`)
}

func TestServeStreamEnrichment(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer active" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer provider.Close()
	v := validator.NewHTTPValidator(validator.ValidatorDef{
		Name: "local", RuleIDs: []string{"local.marker"},
		HTTP: validator.HTTPDef{
			URL: provider.URL, Method: "GET", Auth: validator.AuthDef{Type: "bearer", SecretGroup: "secret"},
			SuccessCodes: []int{200}, FailureCodes: []int{401},
		},
	}, provider.Client())
	dir := t.TempDir()
	for _, name := range []string{"active", "revoked"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".txt"), []byte("marker="+name), 0600))
	}
	for _, kind := range []string{"scan_path", "scan_git"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "scan_git" {
				if _, err := exec.LookPath("git"); err != nil {
					t.Skip("git not available")
				}
				for _, args := range [][]string{{"init"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "fixtures"}} {
					cmd := exec.Command("git", args...)
					cmd.Dir = dir
					out, err := cmd.CombinedOutput()
					require.NoError(t, err, "%s", out)
				}
			}
			in := fmt.Sprintf(`{"type":%q,"payload":{"path":%q,"validate":true,"score":true,"accessibility":"private"}}`, kind, dir)
			replies := runRequests(t, validator.NewEngine(2, v), in)
			require.Len(t, replies, 3)
			require.Equal(t, kind+"_done", replies[2].Type)
			statuses := make(map[string]types.ValidationStatus)
			for _, reply := range replies[:2] {
				require.Equal(t, kind+"_result", reply.Type)
				var result ScanBlobResult
				require.NoError(t, json.Unmarshal(reply.Data, &result))
				require.Len(t, result.Matches, 1)
				hit := result.Matches[0]
				require.NotNil(t, hit.ValidationResult)
				statuses[filepath.Base(result.Source)] = hit.ValidationResult.Status
				require.NotNil(t, result.Scores[hit.FindingID])
				require.Equal(t, 48, result.Scores[hit.FindingID].Final)
			}
			require.Equal(t, map[string]types.ValidationStatus{"active.txt": types.StatusValid, "revoked.txt": types.StatusInvalid}, statuses)
		})
	}
}
