package validator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nodecodeValidatorTestKey = "sk-nc-4mZ9vT2kL8nR3pW6xY1bC5dQ7fH0jK2sA9wE3uI6oP1"

func nodecodeValidatorDef(t *testing.T) ValidatorDef {
	t.Helper()
	validators, err := LoadEmbeddedValidators()
	require.NoError(t, err)

	for _, v := range validators {
		if v.Name() == "nodecode-api-key" {
			httpValidator, ok := v.(*HTTPValidator)
			require.True(t, ok, "nodecode-api-key should be an HTTP validator")
			return httpValidator.def
		}
	}
	t.Fatal("nodecode-api-key validator is missing from the embedded catalog")
	return ValidatorDef{}
}

func nodecodeValidatorMatch(key string) *types.Match {
	return &types.Match{
		RuleID:      "kingfisher.nodecode.1",
		Groups:      [][]byte{[]byte(key)},
		NamedGroups: map[string][]byte{"key": []byte(key)},
	}
}

func TestNodecodeValidator_IsRegisteredForRule(t *testing.T) {
	def := nodecodeValidatorDef(t)

	assert.Equal(t, "nodecode-api-key", def.Name)
	assert.Equal(t, []string{"kingfisher.nodecode.1"}, def.RuleIDs)

	v := NewHTTPValidator(def, nil)
	assert.True(t, v.CanValidate("kingfisher.nodecode.1"))
	assert.False(t, v.CanValidate("kingfisher.openrouter.1"))
}

func TestNodecodeValidator_UsesBearerAuthAgainstUsageEndpoint(t *testing.T) {
	def := nodecodeValidatorDef(t)

	assert.Equal(t, http.MethodGet, def.HTTP.Method)
	assert.Equal(t, "https://api.nodecode.ai/v1/usage", def.HTTP.URL)
	assert.Equal(t, "bearer", def.HTTP.Auth.Type)
	assert.Equal(t, "key", def.HTTP.Auth.SecretGroup)
	assert.Equal(t, []int{200}, def.HTTP.SuccessCodes)
	assert.Equal(t, []int{401, 403}, def.HTTP.FailureCodes)
}

func TestNodecodeValidator_SendsKeyAsBearer(t *testing.T) {
	def := nodecodeValidatorDef(t)

	var gotAuth, gotPath, gotVerb string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotVerb = r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"balance_usd":5.0}`))
	}))
	defer srv.Close()

	def.HTTP.URL = srv.URL + "/v1/usage"
	v := NewHTTPValidator(def, srv.Client())

	result, err := v.Validate(context.Background(), nodecodeValidatorMatch(nodecodeValidatorTestKey))
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, types.StatusValid, result.Status)
	assert.Equal(t, "GET", gotVerb)
	assert.Equal(t, "/v1/usage", gotPath)
	assert.Equal(t, "Bearer "+nodecodeValidatorTestKey, gotAuth)
}

func TestNodecodeValidator_RevokedKeyIsInvalid(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			def := nodecodeValidatorDef(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_api_key","message":"Invalid API key."}}`))
			}))
			defer srv.Close()

			def.HTTP.URL = srv.URL + "/v1/usage"
			v := NewHTTPValidator(def, srv.Client())

			result, err := v.Validate(context.Background(), nodecodeValidatorMatch(nodecodeValidatorTestKey))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, types.StatusInvalid, result.Status)
		})
	}
}

func TestNodecodeValidator_KeyNeverAppearsInResultMessage(t *testing.T) {
	def := nodecodeValidatorDef(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"invalid_api_key"}}`))
	}))
	defer srv.Close()

	def.HTTP.URL = srv.URL + "/v1/usage"
	v := NewHTTPValidator(def, srv.Client())

	result, err := v.Validate(context.Background(), nodecodeValidatorMatch(nodecodeValidatorTestKey))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.NotContains(t, result.Message, nodecodeValidatorTestKey)
}
