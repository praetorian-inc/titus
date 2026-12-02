package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

var appSyncURLPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(https://[a-z0-9]+\.appsync-api\.[a-z0-9-]+\.amazonaws\.com/graphql)`),
}

type AppSyncValidator struct {
	client      *http.Client
	overrideURL string
}

func NewAppSyncValidator() *AppSyncValidator {
	return &AppSyncValidator{
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

func NewAppSyncValidatorWithClient(client *http.Client, overrideURL string) *AppSyncValidator {
	return &AppSyncValidator{client: client, overrideURL: overrideURL}
}

func (v *AppSyncValidator) Name() string { return "appsync" }

func (v *AppSyncValidator) CanValidate(ruleID string) bool {
	return ruleID == "np.appsync.1"
}

func (v *AppSyncValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	key := extractNamedGroup(match, "appsync_key")
	if key == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no AppSync key found in match"), nil
	}

	endpoint := v.overrideURL
	if endpoint == "" {
		endpoint = extractAppSyncURL(match.Snippet)
	}
	if endpoint == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "AppSync GraphQL endpoint not found in context"), nil
	}

	body := `{"query":"{ __typename }"}`
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(body))
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("failed to create request: %v", err)), nil
	}
	req.Header.Set("x-api-key", key)
	req.Header.Set("Content-Type", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("request failed: %v", err)), nil
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("valid AppSync API key at %s", endpoint)), nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("invalid AppSync API key: HTTP %d", resp.StatusCode)), nil
	default:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("unexpected status: HTTP %d", resp.StatusCode)), nil
	}
}

func extractAppSyncURL(snippet types.Snippet) string {
	parts := [][]byte{snippet.Before, snippet.Matching, snippet.After}
	for _, pattern := range appSyncURLPatterns {
		for _, part := range parts {
			if m := pattern.FindSubmatch(part); len(m) >= 2 {
				return string(m[1])
			}
		}
	}
	return ""
}
