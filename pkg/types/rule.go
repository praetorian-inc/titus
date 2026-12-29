package types

import (
	"crypto/sha1" // #nosec G505 -- SHA1 is required for compatibility with NoseyParker rule structural IDs; not used as a cryptographic primitive.
	"encoding/hex"
	"regexp"
	"regexp/syntax"
)

// PatternRequirements specifies minimum character-class counts that a captured
// value must satisfy. Reduces false positives for patterns matching generic strings.
type PatternRequirements struct {
	MinDigits        int      `json:"min_digits,omitempty"`
	MinUppercase     int      `json:"min_uppercase,omitempty"`
	MinLowercase     int      `json:"min_lowercase,omitempty"`
	MinSpecialChars  int      `json:"min_special_chars,omitempty"`
	SpecialChars     string   `json:"special_chars,omitempty"`
	IgnoreIfContains []string `json:"ignore_if_contains,omitempty"`
	IgnoreIfEquals   []string `json:"ignore_if_equals,omitempty"`     // Exact, case-sensitive capture values
	IgnorePEMSHA256  string   `json:"ignore_if_pem_sha256,omitempty"` // SHA-256 of the decoded PEM payload
	Luhn             bool     `json:"luhn,omitempty"`

	// IgnoreIfMatches matches a placeholder shape against the whole capture.
	IgnoreIfMatches *CapturePattern `json:"ignore_if_matches,omitempty"`

	// ByCapture contains additional checks on specific named groups. An
	// absent optional group never falls back to a different capture.
	ByCapture map[string]*PatternRequirements `json:"by_capture,omitempty"`
}

// CapturePattern compiles a whole-capture filter for both YAML and JSON rules.
type CapturePattern struct {
	expr string
	re   *regexp.Regexp
}

// UnmarshalText parses the expression before adding anchors. Unbalanced groups
// must not be able to close the wrapper and escape either anchor.
func (p *CapturePattern) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*p = CapturePattern{}
		return nil
	}
	expr := string(text)
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return err
	}
	re, err := regexp.Compile(`\A(?:` + parsed.String() + `)\z`)
	if err != nil {
		return err
	}
	*p = CapturePattern{expr: expr, re: re}
	return nil
}

// MarshalText preserves the original expression across rule round trips.
func (p CapturePattern) MarshalText() ([]byte, error) { return []byte(p.expr), nil }

// Match reports whether the entire capture is a placeholder.
func (p *CapturePattern) Match(text []byte) bool { return p.re != nil && p.re.Match(text) }

// Rule is a detection rule with pattern and metadata.
type Rule struct {
	ID               string   // e.g., "np.aws.1"
	Name             string   // human-readable name
	Pattern          string   // regex pattern
	StructuralID     string   // SHA-1 of pattern (computed)
	Description      string   // optional
	Examples         []string // positive test cases
	NegativeExamples []string // negative test cases
	References       []string // documentation URLs
	Categories       []string // classification tags
	Keywords         []string // keywords for Aho-Corasick prefiltering

	// MinEntropy is the minimum Shannon entropy (bits/char) the secret capture
	// group must have. Matches with entropy <= MinEntropy are rejected.
	// A value of 0 disables the entropy check.
	MinEntropy float64

	// PatternRequirements specifies character-class and content constraints
	// for the captured value. nil means no requirements.
	PatternRequirements *PatternRequirements

	// SecretGroup names the capture group that holds the secret, for rules
	// with several named groups. Empty means: the group named "token", else
	// the sole named group, else positional. The loader rejects rules that
	// have multiple named groups and neither a token group nor SecretGroup.
	SecretGroup string

	// BaseScore is the inherent severity of this rule's secret class,
	// ranging 0-100. Assigned via research per rule. Required.
	BaseScore int

	// Noisy marks rules that produce many false positives and should be
	// disabled by default. Callers opt in via the CLI's --include-noisy flag
	// (or by filtering the slice returned by LoadBuiltinRules themselves).
	Noisy bool

	// Hidden marks helper rules (YAML `visible: false`) that capture context for
	// other rules, such as a client ID or an account name, rather than a secret.
	// Their patterns still run, but the matcher drops their matches before
	// cross-rule dedup, so they are never reported and never displace a
	// reportable match. The zero value is visible.
	Hidden bool
}

// namedGroupRe matches named capture groups like (?P<name>...) and replaces
// them with plain unnamed groups (...) for NoseyParker-compatible hashing.
var namedGroupRe = regexp.MustCompile(`\(\?P<[^>]+>`)

// ComputeStructuralID computes SHA-1 of pattern, normalizing named capture
// groups to unnamed groups for compatibility with NoseyParker's structural IDs.
func (r *Rule) ComputeStructuralID() string {
	normalized := namedGroupRe.ReplaceAllString(r.Pattern, "(")
	// #nosec G401 -- SHA1 is used for content-addressing, not cryptographic integrity. Required for NoseyParker datastore compatibility.
	h := sha1.New()
	h.Write([]byte(normalized))
	return hex.EncodeToString(h.Sum(nil))
}

// Ruleset groups rules together.
type Ruleset struct {
	ID          string
	Name        string
	Description string
	RuleIDs     []string
}
