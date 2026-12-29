package titus_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/praetorian-inc/titus"
	"github.com/praetorian-inc/titus/pkg/scoring"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

// Compile the actual standalone examples, not a second copy of them. Don't
// execute documentation in CI: examples may access files or enable validation.
func TestDocumentedPrograms(t *testing.T) {
	program := regexp.MustCompile("(?ms)^```go\\r?\\n(package main\\b.*?)^```\\r?$")
	for _, path := range []string{"README.md", "docs/library-usage.md", "docs/scoring.md"} {
		t.Run(path, func(t *testing.T) {
			doc, err := os.ReadFile(path)
			require.NoError(t, err)
			blocks := program.FindAllSubmatch(doc, -1)
			require.NotEmpty(t, blocks, "missing standalone Go example")
			for i, block := range blocks {
				file := filepath.Join(t.TempDir(), "main.go")
				require.NoError(t, os.WriteFile(file, block[1], 0o600))
				cmd := exec.CommandContext(t.Context(), "go", "build", "-o", os.DevNull, file)
				cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
				output, err := cmd.CombinedOutput()
				require.NoErrorf(t, err, "program %d: %s", i+1, output)
			}
		})
	}
}

func TestDocumentedCustomRules(t *testing.T) {
	doc, err := os.ReadFile("docs/library-usage.md")
	require.NoError(t, err)
	block := regexp.MustCompile("(?ms)^```yaml\\r?\\n(rules:.*?)^```\\r?$").FindSubmatch(doc)
	require.NotEmpty(t, block, "missing custom rule example")
	path := filepath.Join(t.TempDir(), "custom-rules.yaml")
	require.NoError(t, os.WriteFile(path, block[1], 0o600))
	rules, err := titus.LoadRulesFromFile(path)
	require.NoError(t, err)
	scanner, err := titus.NewScanner(titus.WithRules(rules))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, scanner.Close()) })

	matches, err := scanner.ScanString("widget_prod_a9Zb2XCq84VMs371 widget_dev_9g5Hj38cLpAtsM41")
	require.NoError(t, err)
	var ids []string
	for _, m := range matches {
		ids = append(ids, m.RuleID)
	}
	require.ElementsMatch(t, []string{"widget.prod", "widget.dev"}, ids)
}

func TestDocumentedScorer(t *testing.T) {
	doc, err := os.ReadFile("docs/scoring.md")
	require.NoError(t, err)
	block := regexp.MustCompile("(?ms)^```yaml\\r?\\n(scorers:.*?)^```\\r?$").FindSubmatch(doc)
	require.NotEmpty(t, block, "missing full YAML scorer example")
	scorers, err := scoring.NewLoader().LoadScorers(block[1])
	require.NoError(t, err)
	require.Len(t, scorers, 1)
	require.Len(t, scorers[0].Modifiers, 5)
	// All four static modifiers apply. Scope is disabled, so the HTTP
	// modifier must not contribute to the score or make a network request.
	rule := &types.Rule{ID: "my.custom.rule.1", BaseScore: 10}
	match := &types.Match{
		RuleID:      rule.ID,
		NamedGroups: map[string][]byte{"key_id": []byte("PREFIX123")},
		Snippet:     types.Snippet{Before: []byte("password: api_key="), Matching: make([]byte, 41)},
	}
	engine := scoring.NewEngine(scorers, scoring.EngineConfig{})
	score := engine.Score(t.Context(), &types.Finding{RuleID: rule.ID}, []*types.Match{match}, rule)
	require.Equal(t, 50, score.Final)
	require.Len(t, score.Applied, 4)
}
