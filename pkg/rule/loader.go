package rule

import (
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dlclark/regexp2"
	"github.com/praetorian-inc/titus/pkg/types"
	"gopkg.in/yaml.v3"
)

// Loader handles loading rules from YAML files.
type Loader struct {
	fs fs.FS // embedded filesystem for built-in rules
}

// NewLoader creates a loader with built-in rules from embedded filesystem.
func NewLoader() *Loader {
	return &Loader{
		fs: builtinFS,
	}
}

// NewLoaderWithFS creates a loader with a custom filesystem.
func NewLoaderWithFS(fsys fs.FS) *Loader {
	return &Loader{
		fs: fsys,
	}
}

// LoadRule loads a single rule from YAML bytes.
// Returns error if YAML is invalid or multiple rules are present.
func (l *Loader) LoadRule(data []byte) (*types.Rule, error) {
	var yamlFile yamlRulesFile
	if err := yaml.Unmarshal(data, &yamlFile); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}

	if len(yamlFile.Rules) == 0 {
		return nil, fmt.Errorf("no rules found in YAML")
	}
	if len(yamlFile.Rules) > 1 {
		return nil, fmt.Errorf("expected single rule, found %d", len(yamlFile.Rules))
	}

	return convertYAMLRule(yamlFile.Rules[0])
}

// LoadRuleFile loads a rule from a YAML file path.
func (l *Loader) LoadRuleFile(path string) (*types.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", path, err)
	}
	return l.LoadRule(data)
}

// LoadRulesFromFileMulti loads ALL rules from a single YAML file. Unlike
// LoadRuleFile (which restricts files to exactly one rule), this function
// accepts multi-rule files using the same parsing path as LoadBuiltinRules.
func (l *Loader) LoadRulesFromFileMulti(path string) ([]*types.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", path, err)
	}

	var yamlFile yamlRulesFile
	if err := yaml.Unmarshal(data, &yamlFile); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}

	if len(yamlFile.Rules) == 0 {
		return nil, fmt.Errorf("no rules found in YAML file %s", path)
	}

	rules := make([]*types.Rule, 0, len(yamlFile.Rules))
	for _, yr := range yamlFile.Rules {
		r, err := convertYAMLRule(yr)
		if err != nil {
			return nil, fmt.Errorf("loading %s: %w", path, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// LoadRuleset loads a ruleset from YAML bytes.
// Returns error if YAML is invalid or multiple rulesets are present.
func (l *Loader) LoadRuleset(data []byte) (*types.Ruleset, error) {
	var yamlFile yamlRulesetsFile
	if err := yaml.Unmarshal(data, &yamlFile); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}

	if len(yamlFile.Rulesets) == 0 {
		return nil, fmt.Errorf("no rulesets found in YAML")
	}
	if len(yamlFile.Rulesets) > 1 {
		return nil, fmt.Errorf("expected single ruleset, found %d", len(yamlFile.Rulesets))
	}

	return convertYAMLRuleset(yamlFile.Rulesets[0]), nil
}

// LoadRulesetFile loads a ruleset from a YAML file path.
func (l *Loader) LoadRulesetFile(path string) (*types.Ruleset, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", path, err)
	}
	return l.LoadRuleset(data)
}

// LoadBuiltinRules loads all built-in rules from embedded filesystem.
func (l *Loader) LoadBuiltinRules() ([]*types.Rule, error) {
	var rules []*types.Rule

	err := fs.WalkDir(l.fs, "rules", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".yml" {
			return nil
		}

		data, err := fs.ReadFile(l.fs, path)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", path, err)
		}

		// Parse all rules from the file
		var yamlFile yamlRulesFile
		if err := yaml.Unmarshal(data, &yamlFile); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}

		for _, yr := range yamlFile.Rules {
			rule, err := convertYAMLRule(yr)
			if err != nil {
				return fmt.Errorf("loading %s: %w", path, err)
			}
			rules = append(rules, rule)
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return rules, nil
}

// LoadBuiltinRulesets loads all built-in rulesets from embedded filesystem.
func (l *Loader) LoadBuiltinRulesets() ([]*types.Ruleset, error) {
	var rulesets []*types.Ruleset

	err := fs.WalkDir(l.fs, "rulesets", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".yml" {
			return nil
		}

		data, err := fs.ReadFile(l.fs, path)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", path, err)
		}

		// Parse all rulesets from the file
		var yamlFile yamlRulesetsFile
		if err := yaml.Unmarshal(data, &yamlFile); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}

		for _, yrs := range yamlFile.Rulesets {
			rulesets = append(rulesets, convertYAMLRuleset(yrs))
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return rulesets, nil
}

// convertYAMLRule converts yamlRule to types.Rule and computes StructuralID.
// Returns an error if base_score is missing or out of the valid range [0, 100].
func convertYAMLRule(yr yamlRule) (*types.Rule, error) {
	if yr.BaseScore == nil {
		return nil, fmt.Errorf("rule %s: base_score is required", yr.ID)
	}
	score := *yr.BaseScore
	if score < 0 || score > 100 {
		return nil, fmt.Errorf("rule %s: base_score %d out of range [0, 100]", yr.ID, score)
	}
	if err := checkSecretGroup(yr.ID, yr.Pattern, yr.SecretGroup); err != nil {
		return nil, err
	}
	r := &types.Rule{
		ID:               yr.ID,
		Name:             yr.Name,
		Pattern:          yr.Pattern,
		SecretGroup:      yr.SecretGroup,
		Description:      yr.Description,
		Examples:         yr.Examples,
		NegativeExamples: yr.NegativeExamples,
		References:       yr.References,
		Categories:       yr.Categories,
		MinEntropy:       yr.MinEntropy,
		BaseScore:        score,
		Noisy:            yr.Noisy,
		Hidden:           yr.Visible != nil && !*yr.Visible,
	}
	if yr.PatternRequirements != nil {
		req := yr.PatternRequirements
		r.PatternRequirements = &types.PatternRequirements{}
		target := func(name string) *types.PatternRequirements {
			root := r.PatternRequirements
			if name == "" {
				return root
			}
			if root.ByCapture == nil {
				root.ByCapture = make(map[string]*types.PatternRequirements)
			}
			if root.ByCapture[name] == nil {
				root.ByCapture[name] = &types.PatternRequirements{}
			}
			return root.ByCapture[name]
		}
		target(req.MinDigits.capture).MinDigits = req.MinDigits.value
		target(req.MinUppercase.capture).MinUppercase = req.MinUppercase.value
		target(req.MinLowercase.capture).MinLowercase = req.MinLowercase.value
		special := target(req.MinSpecialChars.capture)
		special.MinSpecialChars, special.SpecialChars = req.MinSpecialChars.value, req.SpecialChars
		target(req.IgnoreIfContains.capture).IgnoreIfContains = req.IgnoreIfContains.value
		target(req.IgnoreIfEquals.capture).IgnoreIfEquals = req.IgnoreIfEquals.value
		target(req.Luhn.capture).Luhn = req.Luhn.value
		if pattern := req.IgnoreIfMatches.value; pattern != "" {
			re := new(types.CapturePattern)
			if err := re.UnmarshalText([]byte(pattern)); err != nil {
				return nil, fmt.Errorf("rule %s: invalid ignore_if_matches: %w", yr.ID, err)
			}
			target(req.IgnoreIfMatches.capture).IgnoreIfMatches = re
		}
		if digest := req.IgnorePEMSHA256.value; digest != "" {
			if _, err := hex.DecodeString(digest); len(digest) != 64 || err != nil {
				return nil, fmt.Errorf("rule %s: ignore_if_pem_sha256 must be a 64-digit hex digest", yr.ID)
			}
			target(req.IgnorePEMSHA256.capture).IgnorePEMSHA256 = strings.ToLower(digest)
		}
		if err := ValidateRequirementTargets(r); err != nil {
			return nil, err
		}
	}
	r.StructuralID = r.ComputeStructuralID()
	return r, nil
}

// ValidateRequirementTargets checks both YAML and JSON rules against actual
// captures, not text in regex comments or literals.
func ValidateRequirementTargets(r *types.Rule) error {
	if r == nil {
		return fmt.Errorf("null rule")
	}
	if r.PatternRequirements == nil || len(r.PatternRequirements.ByCapture) == 0 {
		return nil
	}
	re, err := regexp2.Compile(r.Pattern, regexp2.RE2|regexp2.Multiline)
	if err != nil {
		re, err = regexp2.Compile(r.Pattern, regexp2.None)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	for name, checks := range r.PatternRequirements.ByCapture {
		if name == "" || (name[0] >= '0' && name[0] <= '9') || re.GroupNumberFromName(name) < 1 {
			return fmt.Errorf("rule %s: pattern_requirements capture %q is not a named group", r.ID, name)
		}
		if checks == nil || len(checks.ByCapture) != 0 {
			return fmt.Errorf("rule %s: invalid requirements for capture %q", r.ID, name)
		}
	}
	return nil
}

var namedGroupRe = regexp.MustCompile(`\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>`)

// checkSecretGroup enforces that the capture holding the secret is declared,
// not guessed: a rule with two or more distinct named groups must either name
// one "token" or set secret_group, and secret_group must name a real group.
func checkSecretGroup(id, pattern, secretGroup string) error {
	names := map[string]bool{}
	hasToken := false
	for _, m := range namedGroupRe.FindAllStringSubmatch(pattern, -1) {
		names[m[1]] = true
		if strings.EqualFold(m[1], "token") {
			hasToken = true
		}
	}
	if secretGroup != "" && !names[secretGroup] {
		return fmt.Errorf("rule %s: secret_group %q is not a named capture group in the pattern", id, secretGroup)
	}
	if secretGroup == "" && !hasToken && len(names) >= 2 {
		return fmt.Errorf("rule %s: %d named capture groups and no token group; set secret_group to the one holding the secret", id, len(names))
	}
	return nil
}

// convertYAMLRuleset converts yamlRuleset to types.Ruleset.
func convertYAMLRuleset(yrs yamlRuleset) *types.Ruleset {
	return &types.Ruleset{
		ID:          yrs.ID,
		Name:        yrs.Name,
		Description: yrs.Description,
		RuleIDs:     yrs.RuleIDs,
	}
}

// FindRuleset returns the ruleset with the given ID, or nil if not found.
func FindRuleset(rulesets []*types.Ruleset, id string) *types.Ruleset {
	for _, rs := range rulesets {
		if rs.ID == id {
			return rs
		}
	}
	return nil
}
