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

var planetScaleUsernamePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:pscale|planetscale).{0,16}?(?:USER|ID|NAME).{0,16}?([a-z0-9]{12})`),
}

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

	username := searchSnippet(match.Snippet, planetScaleUsernamePatterns)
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
	case http.StatusUnauthorized, http.StatusForbidden:
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("invalid PlanetScale credentials: HTTP %d", resp.StatusCode)), nil
	default:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("unexpected status: HTTP %d", resp.StatusCode)), nil
	}
}
