package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// S3Validator checks whether an S3 bucket URL is publicly reachable.
type S3Validator struct {
	client *http.Client
}

func NewS3Validator() *S3Validator {
	return &S3Validator{client: &http.Client{Timeout: 10 * time.Second}}
}

func NewS3ValidatorWithClient(client *http.Client) *S3Validator {
	return &S3Validator{client: client}
}

func (v *S3Validator) Name() string { return "s3" }

func (v *S3Validator) CanValidate(ruleID string) bool {
	return ruleID == "np.s3.1" || ruleID == "np.s3.2"
}

func (v *S3Validator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	bucketURL := extractNamedGroup(match, "bucket_url")
	if bucketURL == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no bucket URL found in match"), nil
	}

	url := "https://" + bucketURL
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("failed to build request: %v", err)), nil
	}

	resp, err := v.client.Do(req)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("request failed: %v", err)), nil
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("S3 bucket is publicly accessible: %s", bucketURL)), nil
	case http.StatusForbidden:
		return types.NewValidationResult(types.StatusValid, 0.5, fmt.Sprintf("S3 bucket exists but access is denied: %s", bucketURL)), nil
	case http.StatusNotFound:
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("S3 bucket does not exist: %s", bucketURL)), nil
	default:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("unexpected HTTP %d for %s", resp.StatusCode, bucketURL)), nil
	}
}
