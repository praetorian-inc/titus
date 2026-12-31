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

func TestAIAPINetworkValidator(t *testing.T) {
	// A made-up string in the shape of a key. Never a real credential.
	const key = "aiapi_0123456789abcdefghijklmnopqrstuvwxyz0123"

	validators, err := LoadEmbeddedValidators()
	require.NoError(t, err)
	var def ValidatorDef
	for _, v := range validators {
		if h, ok := v.(*HTTPValidator); ok && h.Name() == "aiapinetwork-api-key" {
			def = h.def
		}
	}
	require.Equal(t, []string{"titus.aiapinetwork.1"}, def.RuleIDs)
	assert.Equal(t, "https://api.aiapi.network/v1/models", def.HTTP.URL)

	cases := []struct {
		status int
		want   types.ValidationStatus
	}{
		{http.StatusOK, types.StatusValid},
		{http.StatusUnauthorized, types.StatusInvalid},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var auth string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				auth = r.Header.Get("Authorization")
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			def := def
			def.HTTP.URL = srv.URL
			result, err := NewHTTPValidator(def, srv.Client()).Validate(context.Background(), &types.Match{
				RuleID:      "titus.aiapinetwork.1",
				Groups:      [][]byte{[]byte(key)},
				NamedGroups: map[string][]byte{"key": []byte(key)},
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, result.Status)
			assert.Equal(t, "Bearer "+key, auth)
			assert.NotContains(t, result.Message, key)
		})
	}
}
