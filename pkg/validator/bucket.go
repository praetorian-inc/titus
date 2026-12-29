package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/praetorian-inc/titus/pkg/types"
)

// BucketValidator checks whether a cloud storage bucket URL is publicly
// reachable. It handles both S3 and GCS by normalising subdomain-style
// URLs to path-style to avoid TLS wildcard mismatches on dotted names.
type BucketValidator struct {
	name    string
	ruleIDs map[string]bool
	label   string
	host    string // e.g. "s3.amazonaws.com" or "storage.googleapis.com"
	client  *http.Client
}

func NewS3Validator() *BucketValidator {
	return newBucketValidator("s3", []string{"np.s3.1", "np.s3.2"}, "S3", "s3.amazonaws.com", nil)
}

func NewGCSValidator() *BucketValidator {
	return newBucketValidator("gcs", []string{"np.gcs.1", "np.gcs.2"}, "GCS", "storage.googleapis.com", nil)
}

func NewBucketValidatorWithClient(name string, ruleIDs []string, label, host string, client *http.Client) *BucketValidator {
	return newBucketValidator(name, ruleIDs, label, host, client)
}

func newBucketValidator(name string, ruleIDs []string, label, host string, client *http.Client) *BucketValidator {
	ids := make(map[string]bool, len(ruleIDs))
	for _, id := range ruleIDs {
		ids[id] = true
	}
	return &BucketValidator{
		name:    name,
		ruleIDs: ids,
		label:   label,
		host:    host,
		client:  endpointClient(client),
	}
}

func (v *BucketValidator) Name() string               { return v.name }
func (v *BucketValidator) CanValidate(id string) bool { return v.ruleIDs[id] }

func (v *BucketValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	raw := extractNamedGroup(match, "bucket_url")
	if raw == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no bucket URL found in match"), nil
	}

	// Normalise to path-style so dotted bucket names don't break TLS.
	url := v.pathStyleURL(raw)
	if url == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "unrecognized bucket URL"), nil
	}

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
		return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("%s bucket is publicly accessible: %s", v.label, raw)), nil
	case http.StatusNotFound:
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("%s bucket does not exist: %s", v.label, raw)), nil
	default:
		return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("HTTP %d for %s bucket %s", resp.StatusCode, v.label, raw)), nil
	}
}

var (
	bucketName = regexp.MustCompile(`^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$`)
	regionalS3 = regexp.MustCompile(`^s3-[a-z0-9-]+\.amazonaws\.com$`)
)

// pathStyleURL converts a captured bucket URL to path-style HTTPS.
// Subdomain-style "bucket.s3.amazonaws.com" becomes "https://s3.amazonaws.com/bucket".
// Regional variants like "bucket.s3-us-east-2.amazonaws.com" are preserved as
// "https://s3-us-east-2.amazonaws.com/bucket".
// Path-style "s3.amazonaws.com/bucket" stays as-is.
func (v *BucketValidator) pathStyleURL(raw string) string {
	// Direct validation requests don't necessarily come from a built-in
	// rule. Never treat an arbitrary captured host as a request target.
	host, bucket, pathStyle := strings.Cut(raw, "/")
	if !pathStyle {
		_, suffix, ok := strings.Cut(v.host, ".")
		if !ok {
			return ""
		}
		prefix, ok := strings.CutSuffix(raw, "."+suffix)
		if !ok {
			return ""
		}
		i := strings.LastIndexByte(prefix, '.')
		if i <= 0 {
			return ""
		}
		host, bucket = raw[i+1:], raw[:i]
	}
	if host != v.host && (v.host != "s3.amazonaws.com" || !regionalS3.MatchString(host)) {
		return ""
	}
	if !bucketName.MatchString(bucket) {
		return ""
	}
	return "https://" + host + "/" + bucket
}
