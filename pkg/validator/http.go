// pkg/validator/http.go
package validator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/praetorian-inc/titus/pkg/types"
)

// HTTPValidator validates secrets via HTTP requests defined in YAML.
type HTTPValidator struct {
	def    ValidatorDef
	client *http.Client
	inputs []string // group names referenced in request templates
}

// NewHTTPValidator creates a validator from a YAML definition.
func NewHTTPValidator(def ValidatorDef, client *http.Client) *HTTPValidator {
	if client == nil {
		client = http.DefaultClient
	}
	v := &HTTPValidator{def: def, client: client}
	addInputs := func(s string) {
		for _, field := range templateVar.FindAllStringSubmatch(s, -1) {
			v.inputs = append(v.inputs, field[1])
		}
	}
	addInputs(def.HTTP.URL)
	addInputs(def.HTTP.Body)
	addInputs(def.HTTP.Auth.Username)
	for _, h := range def.HTTP.Headers {
		addInputs(h.Value)
	}
	return v
}

// Name returns the validator name.
func (v *HTTPValidator) Name() string {
	return v.def.Name
}

// CanValidate returns true if this validator handles the given rule ID.
func (v *HTTPValidator) CanValidate(ruleID string) bool {
	for _, rid := range v.def.RuleIDs {
		if rid == ruleID {
			return true
		}
	}
	return false
}

// Validate performs HTTP validation against the configured endpoint.
func (v *HTTPValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	for _, name := range v.inputs {
		if len(match.NamedGroups[name]) == 0 {
			return missingInput("missing request field " + name), nil
		}
	}
	secret, err := v.extractSecret(match)
	if err != nil {
		return parseFailure(err, "secret_group not specified in validator config"), nil
	}

	urls := append([]string{v.def.HTTP.URL}, v.def.HTTP.FallbackURLs...)

	for i, rawURL := range urls {
		// A successful primary request needs no fallback-specific fields.
		if i > 0 {
			for _, field := range templateVar.FindAllStringSubmatch(rawURL, -1) {
				if len(match.NamedGroups[field[1]]) == 0 {
					return missingInput("missing request field " + field[1]), nil
				}
			}
		}
		result, err := v.tryURL(ctx, match, secret, rawURL)
		if err != nil {
			return result, err
		}
		// If the primary URL indicates failure and there are more URLs to try,
		// fall through to the next one. This handles regional endpoints where a
		// key valid on one host is rejected by the other.
		if result.Status != types.StatusInvalid || i == len(urls)-1 {
			return result, nil
		}
	}

	return types.NewValidationResult(types.StatusUndetermined, 0, "no URLs to try"), nil
}

func (v *HTTPValidator) tryURL(ctx context.Context, match *types.Match, secret, rawURL string) (*types.ValidationResult, error) {
	url := substituteTemplateVars(rawURL, match.NamedGroups)

	var body io.Reader
	if v.def.HTTP.Body != "" {
		body = strings.NewReader(substituteTemplateVars(v.def.HTTP.Body, match.NamedGroups))
	}
	req, err := http.NewRequestWithContext(ctx, v.def.HTTP.Method, url, body)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("failed to create request: %v", err)), nil
	}

	if err := v.applyAuth(req, secret, match.NamedGroups); err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, err.Error()), nil
	}

	for _, h := range v.def.HTTP.Headers {
		req.Header.Set(h.Name, substituteTemplateVars(h.Value, match.NamedGroups))
	}

	resp, err := v.client.Do(req)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("request failed: %v", err)), nil
	}
	defer func() { _ = resp.Body.Close() }()

	var respBody []byte
	if v.def.HTTP.needsBody() {
		reader := io.Reader(resp.Body)
		if v.def.HTTP.SuccessJSONBool != "" || (v.def.HTTP.SuccessBodyContains == "" && v.def.HTTP.FailureBodyContains == "") {
			reader = io.LimitReader(resp.Body, 1<<20)
		}
		respBody, err = io.ReadAll(reader)
		if err != nil {
			return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("failed to read response body: %v", err)), nil
		}
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}

	result := v.evaluateResponse(resp.StatusCode, respBody)
	v.pullThrough(result, resp.Header, respBody)
	return result, nil
}

func (v *HTTPValidator) pullThrough(result *types.ValidationResult, header http.Header, body []byte) {
	if result == nil || result.Status != types.StatusValid {
		return
	}
	if result.Details == nil {
		result.Details = make(map[string]string)
	}
	for _, name := range v.def.HTTP.Pull.Headers {
		if name == "" {
			continue
		}
		if val := strings.TrimSpace(header.Get(name)); val != "" {
			result.Details[name] = val
			result.Message += " (" + name + ": " + val + ")"
		}
	}
	for _, name := range v.def.HTTP.Pull.JSON {
		if name == "" {
			continue
		}
		if val := jsonFieldString(body, name); val != "" {
			result.Details[name] = val
			result.Message += " (" + name + ": " + val + ")"
		}
	}
}

func jsonFieldString(body []byte, field string) string {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	raw, ok := obj[field]
	if !ok {
		return ""
	}
	switch t := raw.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				continue
			}
			if s = strings.TrimSpace(s); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	default:
		return ""
	}
}

func (v *HTTPValidator) extractSecret(match *types.Match) (string, error) {
	groupName := v.def.HTTP.Auth.SecretGroup
	if groupName == "" {
		return "", fmt.Errorf("secret_group not specified in validator config")
	}

	if value := match.NamedGroups[groupName]; len(value) > 0 {
		return string(value), nil
	}

	// Fall back to positional capture groups for numeric secret_group values
	if idx, err := strconv.Atoi(groupName); err == nil {
		// secret_group "1" = Groups[0] (1-based index)
		zeroIdx := idx - 1
		if zeroIdx >= 0 && zeroIdx < len(match.Groups) && len(match.Groups[zeroIdx]) > 0 {
			return string(match.Groups[zeroIdx]), nil
		}
		return "", missingField("missing positional group " + groupName)
	}

	return "", missingField("missing named group " + groupName)
}

func (v *HTTPValidator) applyAuth(req *http.Request, secret string, groups map[string][]byte) error {
	switch v.def.HTTP.Auth.Type {
	case "none", "":
		// No authentication - URL itself may contain the secret (e.g., Slack webhooks)
		return nil

	case "bearer":
		req.Header.Set("Authorization", "Bearer "+secret)

	case "basic":
		username := substituteTemplateVars(v.def.HTTP.Auth.Username, groups)
		if username == "" {
			username = secret // Secret is the username if not specified
		}
		auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + secret))
		req.Header.Set("Authorization", "Basic "+auth)

	case "header":
		headerName := v.def.HTTP.Auth.HeaderName
		if headerName == "" {
			return fmt.Errorf("header auth requires header_name")
		}
		req.Header.Set(headerName, secret)

	case "query":
		paramName := v.def.HTTP.Auth.QueryParam
		if paramName == "" {
			return fmt.Errorf("query auth requires query_param")
		}
		q := req.URL.Query()
		q.Set(paramName, secret)
		req.URL.RawQuery = q.Encode()

	case "api_key":
		// Sets "Authorization: key=SECRET" or custom prefix
		// Used by Firebase FCM, Google APIs, etc.
		prefix := v.def.HTTP.Auth.KeyPrefix
		if prefix == "" {
			prefix = "key="
		}
		req.Header.Set("Authorization", prefix+secret)

	default:
		return fmt.Errorf("unsupported auth type: %s", v.def.HTTP.Auth.Type)
	}
	return nil
}

func (v *HTTPValidator) evaluateResponse(statusCode int, body []byte) *types.ValidationResult {
	bodyStr := string(body)

	// Check failure body first (takes precedence over success codes)
	if v.def.HTTP.FailureBodyContains != "" && strings.Contains(bodyStr, v.def.HTTP.FailureBodyContains) {
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("HTTP %d - response body indicates invalid credentials", statusCode))
	}

	// Check success codes
	for _, code := range v.def.HTTP.SuccessCodes {
		if statusCode == code {
			// Some APIs return HTTP 200 even when the submitted challenge
			// failed. That alone establishes neither validity nor revocation.
			if field := v.def.HTTP.SuccessJSONBool; field != "" {
				var data map[string]json.RawMessage
				if err := json.Unmarshal(body, &data); err != nil || string(data[field]) != "true" {
					return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("HTTP %d - response did not confirm credentials", statusCode))
				}
			}
			if v.def.HTTP.SuccessBodyContains != "" {
				if strings.Contains(bodyStr, v.def.HTTP.SuccessBodyContains) {
					return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("HTTP %d - credentials accepted", statusCode))
				}
				// Status code matched but body didn't - treat as invalid
				return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("HTTP %d - response body indicates invalid credentials", statusCode))
			}
			return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("HTTP %d - credentials accepted", statusCode))
		}
	}

	// Check failure codes
	for _, code := range v.def.HTTP.FailureCodes {
		if statusCode == code {
			return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("HTTP %d - credentials rejected", statusCode))
		}
	}

	// Unknown status code
	return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("HTTP %d - unexpected status code", statusCode))
}

var templateVar = regexp.MustCompile(`\{\{\s*\.?([a-zA-Z0-9_-]+)\s*\}\}`)

// Expand only the original template. A capture containing another placeholder
// is data, never an instruction to substitute a second credential.
func substituteTemplateVars(s string, groups map[string][]byte) string {
	if !strings.Contains(s, "{{") {
		return s
	}
	return templateVar.ReplaceAllStringFunc(s, func(field string) string {
		name := strings.TrimPrefix(strings.TrimSpace(field[2:len(field)-2]), ".")
		return string(groups[name])
	})
}
