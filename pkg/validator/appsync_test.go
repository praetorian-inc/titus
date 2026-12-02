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

func TestAppSync_Valid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "da2-nmaqhbb63zabjactesiydcfuvu", r.Header.Get("x-api-key"))
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
	}))
	defer server.Close()

	v := NewAppSyncValidatorWithClient(server.Client(), server.URL+"/graphql")
	match := &types.Match{
		RuleID:      "np.appsync.1",
		NamedGroups: map[string][]byte{"appsync_key": []byte("da2-nmaqhbb63zabjactesiydcfuvu")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestAppSync_Invalid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	v := NewAppSyncValidatorWithClient(server.Client(), server.URL+"/graphql")
	match := &types.Match{
		RuleID:      "np.appsync.1",
		NamedGroups: map[string][]byte{"appsync_key": []byte("da2-invalidkeyxxxxxxxxxxxxxxxxx")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
}

func TestAppSync_NoEndpoint(t *testing.T) {
	v := NewAppSyncValidator()
	match := &types.Match{
		RuleID:      "np.appsync.1",
		NamedGroups: map[string][]byte{"appsync_key": []byte("da2-nmaqhbb63zabjactesiydcfuvu")},
		Snippet:     types.Snippet{Before: []byte("some unrelated context")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "endpoint not found")
}

func TestAppSync_NoKey(t *testing.T) {
	v := NewAppSyncValidator()
	match := &types.Match{
		RuleID:      "np.appsync.1",
		NamedGroups: map[string][]byte{},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "no AppSync key found")
}

func TestAppSync_CanValidate(t *testing.T) {
	v := NewAppSyncValidator()
	assert.True(t, v.CanValidate("np.appsync.1"))
	assert.False(t, v.CanValidate("np.aws.1"))
	assert.False(t, v.CanValidate("kingfisher.other.1"))
}

func TestAppSyncURLExtraction(t *testing.T) {
	tests := []struct {
		name    string
		snippet types.Snippet
		want    string
	}{
		{
			name:    "standard endpoint",
			snippet: types.Snippet{Before: []byte("https://abc123def.appsync-api.us-east-1.amazonaws.com/graphql")},
			want:    "https://abc123def.appsync-api.us-east-1.amazonaws.com/graphql",
		},
		{
			name:    "eu-west region",
			snippet: types.Snippet{After: []byte("url=https://xyz789.appsync-api.eu-west-1.amazonaws.com/graphql")},
			want:    "https://xyz789.appsync-api.eu-west-1.amazonaws.com/graphql",
		},
		{
			name:    "case insensitive",
			snippet: types.Snippet{Before: []byte("HTTPS://ABC123.APPSYNC-API.US-EAST-1.AMAZONAWS.COM/GRAPHQL")},
			want:    "HTTPS://ABC123.APPSYNC-API.US-EAST-1.AMAZONAWS.COM/GRAPHQL",
		},
		{
			name:    "no match",
			snippet: types.Snippet{Before: []byte("https://api.example.com/graphql")},
			want:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, searchSnippet(tt.snippet, appSyncURLPatterns))
		})
	}
}
