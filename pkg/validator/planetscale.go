package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"

	"github.com/praetorian-inc/titus/pkg/types"
)

const planetScaleTokenRuleID = "kingfisher.planetscale.1"

var planetScaleIDPattern = regexp.MustCompile(
	`(?i)(?:pscale|planetscale)[_-](?:service[_-]token[_-]id|token[_-]id|user(?:name)?|id)\s*[=:]\s*["']?([a-z0-9]{12})\b`,
)

type PlanetScaleValidator struct {
	client      *http.Client
	overrideURL string
}

func NewPlanetScaleValidator() *PlanetScaleValidator {
	return NewPlanetScaleValidatorWithClient(nil, "")
}

func NewPlanetScaleValidatorWithClient(client *http.Client, overrideURL string) *PlanetScaleValidator {
	return &PlanetScaleValidator{client: endpointClient(client), overrideURL: overrideURL}
}

func (v *PlanetScaleValidator) Name() string { return "planetscale" }

func (v *PlanetScaleValidator) CanValidate(ruleID string) bool {
	return ruleID == planetScaleTokenRuleID
}

func (v *PlanetScaleValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	token := extractNamedGroup(match)
	if token == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no token found in match"), nil
	}

	username := extractPlanetScaleUsername(match.Snippet)
	if username == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "PlanetScale service token ID not found in context"), nil
	}

	apiURL := "https://api.planetscale.com/v1/user"
	if v.overrideURL != "" {
		apiURL = v.overrideURL
	}

	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("failed to create request: %v", err)), nil
	}
	req.Header.Set("Authorization", username+":"+token)
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("request failed: %v", err)), nil
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return types.NewValidationResult(types.StatusValid, 1.0, "valid PlanetScale service token"), nil
	case http.StatusUnauthorized:
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("invalid PlanetScale credentials: HTTP %d", resp.StatusCode)), nil
	case http.StatusForbidden:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("PlanetScale returned 403 (token may be valid but lack /v1/user scope): HTTP %d", resp.StatusCode)), nil
	default:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("unexpected status: HTTP %d", resp.StatusCode)), nil
	}
}

// extractPlanetScaleUsername collects all service-token-ID matches from Before
// and After (skipping Matching to avoid self-matching the token). Returns the
// ID only when every match agrees on the same value; returns "" when no match
// is found or when distinct IDs compete (ambiguous).
func extractPlanetScaleUsername(snippet types.Snippet) string {
	seen := map[string]struct{}{}
	for _, part := range [][]byte{snippet.Before, snippet.After} {
		for _, m := range planetScaleIDPattern.FindAllSubmatch(part, -1) {
			if len(m) >= 2 {
				seen[string(m[1])] = struct{}{}
			}
		}
	}
	if len(seen) != 1 {
		return ""
	}
	for id := range seen {
		return id
	}
	return ""
}
