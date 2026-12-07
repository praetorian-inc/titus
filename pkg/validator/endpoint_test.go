package validator

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type endpointTransport func(*http.Request) (*http.Response, error)

func (f endpointTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEndpointKeyRouting(t *testing.T) {
	const key = "synthetic-test-key"
	for _, tc := range []struct {
		name, rule, group, header string
		first, second, wantPath   string
		newValidator              func(*http.Client, string) Validator
	}{
		{"AppSync", appSyncRuleID, "appsync_key", "x-api-key",
			"https://one.appsync-api.us-east-1.amazonaws.com/graphql", "https://two.appsync-api.us-east-1.amazonaws.com/graphql", "/graphql",
			func(c *http.Client, url string) Validator { return NewAppSyncValidatorWithClient(c, url) }},
		{"AzureSearch", azureSearchRuleID, "token", "api-key",
			"https://one.search.windows.net/indexes/test_one", "https://one.search.windows.net/indexes/test_two", "/indexes/test_one/docs",
			func(c *http.Client, url string) Validator { return NewAzureSearchValidatorWithClient(c, url) }},
	} {
		t.Run(tc.name+"/endpoint selection", func(t *testing.T) {
			var requests int
			client := &http.Client{Transport: endpointTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				assert.Equal(t, key, r.Header.Get(tc.header))
				assert.Equal(t, tc.wantPath, r.URL.Path)
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			})}
			e := NewEngine(1, tc.newValidator(client, ""))
			m := &types.Match{RuleID: tc.rule, NamedGroups: map[string][]byte{tc.group: []byte(key)}, Snippet: types.Snippet{
				Before: []byte(tc.first + "\n"), Matching: []byte(key), After: []byte("\n" + tc.first),
			}}
			// Repeated mentions are one endpoint; this also primes the verdict cache.
			result, err := e.ValidateMatch(t.Context(), m)
			require.NoError(t, err)
			require.Equal(t, types.StatusValid, result.Status)
			require.Equal(t, 1, requests)

			m.Snippet.Before = []byte(tc.first + "\n" + tc.second + "\n")
			result = <-e.ValidateAsync(t.Context(), m)
			require.Equal(t, types.StatusUndetermined, result.Status)
			require.Equal(t, 1, requests, "ambiguous context must not send a request")
		})
		t.Run(tc.name+"/redirect", func(t *testing.T) {
			var sourceHits, targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer target.Close()
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sourceHits.Add(1)
				if r.Header.Get(tc.header) != key {
					t.Error("missing key at original endpoint")
				}
				http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			}))
			defer source.Close()
			v := tc.newValidator(source.Client(), source.URL)
			result, err := v.Validate(t.Context(), &types.Match{NamedGroups: map[string][]byte{tc.group: []byte(key)}})
			require.NoError(t, err)
			require.EqualValues(t, 1, sourceHits.Load())
			require.Zero(t, targetHits.Load(), "redirect target must receive no request")
			require.Equal(t, types.StatusUndetermined, result.Status)
		})
	}
}
