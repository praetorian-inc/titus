package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"

	"github.com/praetorian-inc/titus/pkg/types"
)

const azureSearchRuleID = "kingfisher.azuresearch.key.1"

var azureSearchURL = regexp.MustCompile(`(?i)https://[a-z0-9-]+\.search\.windows\.net/indexes/[a-z0-9_-]+`)

type AzureSearchValidator struct {
	client      *http.Client
	overrideURL string
}

func NewAzureSearchValidator() *AzureSearchValidator {
	return NewAzureSearchValidatorWithClient(nil, "")
}

func NewAzureSearchValidatorWithClient(client *http.Client, overrideURL string) *AzureSearchValidator {
	return &AzureSearchValidator{client: endpointClient(client), overrideURL: overrideURL}
}

func (v *AzureSearchValidator) Name() string { return "azuresearch" }

func (v *AzureSearchValidator) CanValidate(ruleID string) bool {
	return ruleID == azureSearchRuleID
}

func (v *AzureSearchValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	token := extractNamedGroup(match, "token")
	if token == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no token found in match"), nil
	}

	searchURL := v.overrideURL
	if searchURL == "" {
		searchURL = uniqueEndpoint(match.Snippet, azureSearchURL)
	}
	if searchURL == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "Azure Search URL not found or ambiguous in context"), nil
	}

	url := searchURL + "/docs?search=%2a&$top=0&api-version=2024-07-01"
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("failed to create request: %v", err)), nil
	}
	req.Header.Set("api-key", token)

	resp, err := v.client.Do(req)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("request failed: %v", err)), nil
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("valid Azure Search key at %s", searchURL)), nil
	case http.StatusForbidden, http.StatusUnauthorized:
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("invalid Azure Search key: HTTP %d", resp.StatusCode)), nil
	default:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("unexpected status: HTTP %d", resp.StatusCode)), nil
	}
}
