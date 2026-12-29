package validator

import (
	"io"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestMissingInputDiagnostics(t *testing.T) {
	engine := NewDefaultEngine(2)
	const value = "synthetic-private-value"
	for _, tc := range []struct{ rule, group, need string }{
		{"np.aws.1", "key_id", "secret_key"},
		{"np.azure.7", "client_secret", "client_id"},
		{"np.azure.1", "account_key", "account_name"},
		{"np.redis.1", "password", "host"},
		{"np.appsync.1", "appsync_key", "endpoint"},
		{"np.shopify.3", "token", "domain"},
		{"kingfisher.looker.2", "client_id", "client secret"},
		{"kingfisher.gcp.3", "key_id", "service account JSON"},
		{"kingfisher.azureopenai.1", "token", "host"},
		{"kingfisher.algolia.1", "token", "appid"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			m := &types.Match{RuleID: tc.rule, NamedGroups: map[string][]byte{tc.group: []byte(value)}}
			result, err := engine.ValidateUncached(t.Context(), m)
			require.NoError(t, err)
			require.Equal(t, types.StatusUndetermined, result.Status)
			require.Zero(t, result.Confidence)
			require.Equal(t, MissingInputReason, result.Details["reason"])
			require.Contains(t, result.Message, tc.need)
			require.NotContains(t, result.Message, value)
		})
	}
}

func TestIncompleteCredentialsDoNotPoisonCache(t *testing.T) {
	engine := NewEngine(1, NewAWSValidatorWithClient(&mockSTSClient{callerIdentity: &sts.GetCallerIdentityOutput{}}))
	m := &types.Match{RuleID: "np.aws.6", NamedGroups: map[string][]byte{"secret_key": []byte("synthetic")}}
	first := <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, MissingInputReason, first.Details["reason"])
	m.NamedGroups["key_id"] = []byte("test-id")
	complete, err := engine.ValidateMatch(t.Context(), m)
	require.NoError(t, err)
	require.Equal(t, types.StatusValid, complete.Status)
	m.NamedGroups["key_id"] = nil
	last := <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, MissingInputReason, last.Details["reason"])
}

func TestRequestTemplateInputs(t *testing.T) {
	def := ValidatorDef{RuleIDs: []string{"test.template"}, HTTP: HTTPDef{
		URL: "https://example.org/{{ .tenant }}", Method: "POST",
		Body: "client_id={{client_id}}", Headers: []Header{{Name: "X-Region", Value: "{{ region }}"}},
		Auth: AuthDef{Type: "basic", Username: "{{.user}}", SecretGroup: "token"}, SuccessCodes: []int{200},
	}}
	calls := 0
	client := &http.Client{Transport: endpointTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		user, password, ok := r.BasicAuth()
		require.True(t, ok)
		require.Equal(t, "alice", user)
		require.Equal(t, "synthetic", password)
		require.Equal(t, "/org", r.URL.Path)
		require.Equal(t, "eu", r.Header.Get("X-Region"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, "client_id={{token}}", string(body), "captures must not be expanded recursively")
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})}
	engine := NewEngine(2, NewHTTPValidator(def, client))
	m := &types.Match{RuleID: "test.template", NamedGroups: map[string][]byte{
		"token": []byte("synthetic"), "tenant": []byte("org"), "user": []byte("alice"),
		"region": []byte("eu"), "client_id": []byte("{{token}}"),
	}}
	for _, field := range []string{"token", "tenant", "user", "region", "client_id"} {
		value := m.NamedGroups[field]
		m.NamedGroups[field] = nil
		result, err := engine.ValidateMatch(t.Context(), m)
		require.NoError(t, err)
		require.Equal(t, MissingInputReason, result.Details["reason"])
		require.Contains(t, result.Message, field)
		require.Zero(t, calls)
		m.NamedGroups[field] = value
	}
	result, err := engine.ValidateMatch(t.Context(), m)
	require.NoError(t, err)
	require.Equal(t, types.StatusValid, result.Status)
	m.Snippet.Before = []byte("different file")
	cached := <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, types.StatusValid, cached.Status)
	require.Equal(t, 1, calls)
}

func TestMissingInputIsNotAParseOrProviderFailure(t *testing.T) {
	v := NewSentryDSNValidator()
	for _, tc := range []struct{ dsn, reason string }{
		{"https://synthetic@example.org/", MissingInputReason},
		{"https://synthetic@%zz.invalid/1", ""},
		{"https://synthetic@localhost/1", ""},
	} {
		res, err := v.Validate(t.Context(), &types.Match{Groups: [][]byte{[]byte(tc.dsn)}})
		require.NoError(t, err)
		require.Equal(t, tc.reason, res.Details["reason"])
		require.NotContains(t, res.Message, "synthetic")
	}
}

func TestManualValidationDoesNotClaimAutomaticSupport(t *testing.T) {
	engine := NewDefaultEngine(1)
	require.False(t, engine.CanValidate("np.jamf.1"))
	m := &types.Match{RuleID: "np.jamf.1", NamedGroups: map[string][]byte{"token": []byte("synthetic")}}
	result := <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, types.StatusUndetermined, result.Status)
	require.Equal(t, "manual_validation", result.Details["reason"])
	require.Contains(t, InputWarning(result), "instance URL")
	require.Contains(t, InputWarning(result), "client ID")
	require.Contains(t, InputWarning(result), "username")
	m.RuleID = "unknown"
	require.Empty(t, InputWarning(<-engine.ValidateAsync(t.Context(), m)))
}

func TestMissingFallbackOnlyMattersAfterRejection(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: endpointTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, "primary.example.org", r.URL.Host)
		status := http.StatusOK
		if r.Header.Get("Authorization") == "Bearer rejected" {
			status = http.StatusUnauthorized
		}
		return &http.Response{StatusCode: status, Body: http.NoBody}, nil
	})}
	v := NewHTTPValidator(ValidatorDef{HTTP: HTTPDef{
		URL: "https://primary.example.org", FallbackURLs: []string{"https://{{region}}.example.org"},
		Auth: AuthDef{Type: "bearer", SecretGroup: "token"}, SuccessCodes: []int{200}, FailureCodes: []int{401},
	}}, client)
	for _, token := range []string{"accepted", "rejected"} {
		r, err := v.Validate(t.Context(), &types.Match{NamedGroups: map[string][]byte{"token": []byte(token)}})
		require.NoError(t, err)
		if token == "accepted" {
			require.Equal(t, types.StatusValid, r.Status)
			require.Empty(t, InputWarning(r))
		} else {
			require.Equal(t, types.StatusUndetermined, r.Status)
			require.Contains(t, InputWarning(r), "region")
		}
	}
	require.Equal(t, 2, calls)
}
