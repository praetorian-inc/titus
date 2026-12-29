package rule

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// A plain requirement applies to the rule's secret. An object can select
// another named capture for this check only, without changing the secret.
type yamlRequirement[T any] struct {
	capture string
	value   T
}

func (r *yamlRequirement[T]) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return node.Decode(&r.value)
	}
	key := "value"
	if _, list := any(r.value).([]string); list {
		key = "values"
	}
	var fields map[string]yaml.Node
	if err := node.Decode(&fields); err != nil {
		return err
	}
	name, value := fields["capture"], fields[key]
	if len(fields) != 2 || name.Tag != "!!str" || name.Value == "" || value.Kind == 0 || value.Tag == "!!null" ||
		(value.Tag == "!!str" && value.Value == "") {
		return fmt.Errorf("line %d: targeted requirement needs capture and %s", node.Line, key)
	}
	r.capture = name.Value
	return value.Decode(&r.value)
}

// yamlPatternRequirements is the intermediate struct for parsing pattern requirements.
type yamlPatternRequirements struct {
	MinDigits        yamlRequirement[int]      `yaml:"min_digits,omitempty"`
	MinUppercase     yamlRequirement[int]      `yaml:"min_uppercase,omitempty"`
	MinLowercase     yamlRequirement[int]      `yaml:"min_lowercase,omitempty"`
	MinSpecialChars  yamlRequirement[int]      `yaml:"min_special_chars,omitempty"`
	SpecialChars     string                    `yaml:"special_chars,omitempty"`
	IgnoreIfContains yamlRequirement[[]string] `yaml:"ignore_if_contains,omitempty"`
	IgnoreIfEquals   yamlRequirement[[]string] `yaml:"ignore_if_equals,omitempty"`
	IgnoreIfMatches  yamlRequirement[string]   `yaml:"ignore_if_matches,omitempty"`
	IgnorePEMSHA256  yamlRequirement[string]   `yaml:"ignore_if_pem_sha256,omitempty"`
	Luhn             yamlRequirement[bool]     `yaml:"luhn,omitempty"`
}

// yamlRule is the intermediate struct for parsing NoseyParker YAML rule format.
// Maps YAML fields to types.Rule structure.
type yamlRule struct {
	Name                string                   `yaml:"name"`
	ID                  string                   `yaml:"id"`
	Pattern             string                   `yaml:"pattern"`
	Description         string                   `yaml:"description,omitempty"`
	Examples            []string                 `yaml:"examples,omitempty"`
	NegativeExamples    []string                 `yaml:"negative_examples,omitempty"`
	References          []string                 `yaml:"references,omitempty"`
	Categories          []string                 `yaml:"categories,omitempty"`
	MinEntropy          float64                  `yaml:"min_entropy,omitempty"`
	PatternRequirements *yamlPatternRequirements `yaml:"pattern_requirements,omitempty"`
	SecretGroup         string                   `yaml:"secret_group,omitempty"`
	BaseScore           *int                     `yaml:"base_score"`
	Noisy               bool                     `yaml:"noisy,omitempty"`
	Visible             *bool                    `yaml:"visible,omitempty"` // nil means visible
}

// yamlRulesFile represents the top-level structure of a rules YAML file.
// NoseyParker format uses a "rules" array at the top level.
type yamlRulesFile struct {
	Rules []yamlRule `yaml:"rules"`
}

// yamlRuleset is the intermediate struct for parsing NoseyParker YAML ruleset format.
type yamlRuleset struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Description string   `yaml:"description,omitempty"`
	RuleIDs     []string `yaml:"include_rule_ids"`
}

// yamlRulesetsFile represents the top-level structure of a rulesets YAML file.
type yamlRulesetsFile struct {
	Rulesets []yamlRuleset `yaml:"rulesets"`
}
