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

func TestAzureSearch_Valid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "XK8TnSRDXsoxiFYiH6Ix2aBC6jvWozd9Ida1yNjWgFHSjeDlblDK", r.Header.Get("api-key"))
		assert.Contains(t, r.URL.Path, "/docs")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"value":[]}`))
	}))
	defer server.Close()

	v := NewAzureSearchValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:      "kingfisher.azuresearch.key.1",
		NamedGroups: map[string][]byte{"token": []byte("XK8TnSRDXsoxiFYiH6Ix2aBC6jvWozd9Ida1yNjWgFHSjeDlblDK")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestAzureSearch_Invalid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	v := NewAzureSearchValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:      "kingfisher.azuresearch.key.1",
		NamedGroups: map[string][]byte{"token": []byte("InvalidKeyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
}

func TestAzureSearch_NoURL(t *testing.T) {
	v := NewAzureSearchValidator()
	match := &types.Match{
		RuleID:      "kingfisher.azuresearch.key.1",
		NamedGroups: map[string][]byte{"token": []byte("XK8TnSRDXsoxiFYiH6Ix2aBC6jvWozd9Ida1yNjWgFHSjeDlblDK")},
		Snippet:     types.Snippet{Before: []byte("some unrelated context")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "URL not found")
}

func TestAzureSearch_NoToken(t *testing.T) {
	v := NewAzureSearchValidator()
	match := &types.Match{
		RuleID:      "kingfisher.azuresearch.key.1",
		NamedGroups: map[string][]byte{},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "no token found")
}

func TestAzureSearch_CanValidate(t *testing.T) {
	v := NewAzureSearchValidator()
	assert.True(t, v.CanValidate("kingfisher.azuresearch.key.1"))
	assert.False(t, v.CanValidate("kingfisher.azuresearch.url.1"))
	assert.False(t, v.CanValidate("kingfisher.other.1"))
}

func TestAzureSearchURLExtraction(t *testing.T) {
	tests := []struct {
		name    string
		snippet types.Snippet
		want    string
	}{
		{
			name:    "full URL with index",
			snippet: types.Snippet{Before: []byte("https://myservice.search.windows.net/indexes/myindex")},
			want:    "https://myservice.search.windows.net/indexes/myindex",
		},
		{
			name:    "base URL without index returns empty",
			snippet: types.Snippet{After: []byte("url=https://svc123.search.windows.net")},
			want:    "",
		},
		{
			name:    "no match",
			snippet: types.Snippet{Before: []byte("https://example.com/api")},
			want:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, searchSnippet(tt.snippet, azureSearchURLPatterns))
		})
	}
}
