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

func TestPlanetScale_Valid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "a3c5fg7h2jkm:pscale_tkn_abcdefghijklmnopqrstuvwxyZ1234567890_ABCDEF", r.Header.Get("Authorization"))
		assert.Equal(t, "application/json", r.Header.Get("Accept"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"abc123","username":"testuser"}`))
	}))
	defer server.Close()

	v := NewPlanetScaleValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:  "kingfisher.planetscale.1",
		Groups:  [][]byte{[]byte("pscale_tkn_abcdefghijklmnopqrstuvwxyZ1234567890_ABCDEF")},
		Snippet: types.Snippet{Before: []byte("pscale_user = a3c5fg7h2jkm")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestPlanetScale_Invalid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	v := NewPlanetScaleValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:  "kingfisher.planetscale.1",
		Groups:  [][]byte{[]byte("bad-token-value")},
		Snippet: types.Snippet{Before: []byte("pscale_user = a3c5fg7h2jkm")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
}

func TestPlanetScale_NoToken(t *testing.T) {
	v := NewPlanetScaleValidator()
	match := &types.Match{
		RuleID: "kingfisher.planetscale.1",
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "no token found")
}

func TestPlanetScale_NoUsername(t *testing.T) {
	v := NewPlanetScaleValidator()
	match := &types.Match{
		RuleID:  "kingfisher.planetscale.1",
		Groups:  [][]byte{[]byte("pscale_tkn_abcdefghijklmnopqrstuvwxyZ1234567890_ABCDEF")},
		Snippet: types.Snippet{Before: []byte("some unrelated context")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "service token ID not found")
}

func TestPlanetScale_CanValidate(t *testing.T) {
	v := NewPlanetScaleValidator()
	assert.True(t, v.CanValidate("kingfisher.planetscale.1"))
	assert.False(t, v.CanValidate("kingfisher.planetscale.2"))
	assert.False(t, v.CanValidate("kingfisher.other.1"))
}

func TestPlanetScaleUsernameExtraction(t *testing.T) {
	tests := []struct {
		name    string
		snippet types.Snippet
		want    string
	}{
		{
			name:    "pscale_user assignment",
			snippet: types.Snippet{Before: []byte("pscale_user = a3c5fg7h2jkm")},
			want:    "a3c5fg7h2jkm",
		},
		{
			name:    "planetscale_id colon",
			snippet: types.Snippet{After: []byte("planetscale_id: hg3mrnz8v1t7")},
			want:    "hg3mrnz8v1t7",
		},
		{
			name:    "PSCALE_USERNAME env var",
			snippet: types.Snippet{Before: []byte("PSCALE_USERNAME=ab12cd34ef56")},
			want:    "ab12cd34ef56",
		},
		{
			name:    "service_token_id key",
			snippet: types.Snippet{Before: []byte("PLANETSCALE_SERVICE_TOKEN_ID=a3c5fg7h2jkm")},
			want:    "a3c5fg7h2jkm",
		},
		{
			name:    "token_id key",
			snippet: types.Snippet{Before: []byte("PSCALE_TOKEN_ID=ab12cd34ef56")},
			want:    "ab12cd34ef56",
		},
		{
			name:    "no match",
			snippet: types.Snippet{Before: []byte("some random text without planetscale info")},
			want:    "",
		},
		{
			name:    "skips Matching part to avoid self-match",
			snippet: types.Snippet{Matching: []byte("pscale_id = a3c5fg7h2jkm")},
			want:    "",
		},
		{
			name:    "rejects DATABASE_NAME as false ID source",
			snippet: types.Snippet{Before: []byte("PLANETSCALE_DATABASE_NAME=myproductiondb")},
			want:    "",
		},
		{
			name:    "picks real ID when DATABASE_NAME also present",
			snippet: types.Snippet{Before: []byte("PLANETSCALE_DATABASE_NAME=myproductiondb\nPLANETSCALE_SERVICE_TOKEN_ID=a3c5fg7h2jkm")},
			want:    "a3c5fg7h2jkm",
		},
		{
			name:    "ambiguous: two distinct IDs returns empty",
			snippet: types.Snippet{Before: []byte("pscale_id=a3c5fg7h2jkm"), After: []byte("pscale_id=zz99xx88ww77")},
			want:    "",
		},
		{
			name:    "repeated same ID is not ambiguous",
			snippet: types.Snippet{Before: []byte("pscale_id=a3c5fg7h2jkm"), After: []byte("pscale_user=a3c5fg7h2jkm")},
			want:    "a3c5fg7h2jkm",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, extractPlanetScaleUsername(tt.snippet))
		})
	}
}

func TestPlanetScale_AmbiguousID_NoRequest(t *testing.T) {
	requestMade := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	v := NewPlanetScaleValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:  "kingfisher.planetscale.1",
		Groups:  [][]byte{[]byte("bad-token-value")},
		Snippet: types.Snippet{Before: []byte("pscale_id=a3c5fg7h2jkm"), After: []byte("pscale_id=zz99xx88ww77")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.False(t, requestMade, "no HTTP request should be made when IDs are ambiguous")
}

func TestPlanetScale_DatabaseNameOnly_NoRequest(t *testing.T) {
	requestMade := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	v := NewPlanetScaleValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:  "kingfisher.planetscale.1",
		Groups:  [][]byte{[]byte("bad-token-value")},
		Snippet: types.Snippet{Before: []byte("PLANETSCALE_DATABASE_NAME=myproductiondb")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.False(t, requestMade, "no HTTP request should be made when only DATABASE_NAME is present")
}

func TestPlanetScale_Forbidden(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	v := NewPlanetScaleValidatorWithClient(server.Client(), server.URL)
	match := &types.Match{
		RuleID:  "kingfisher.planetscale.1",
		Groups:  [][]byte{[]byte("bad-token-value")},
		Snippet: types.Snippet{Before: []byte("pscale_user = a3c5fg7h2jkm")},
	}
	result, err := v.Validate(context.Background(), match)
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "403")
}
