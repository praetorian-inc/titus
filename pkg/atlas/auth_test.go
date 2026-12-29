package atlas

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

type atlasTransport func(*http.Request) (*http.Response, error)

func (f atlasTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAtlasAuth(t *testing.T) {
	for _, method := range []string{"digest", "service-account"} {
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{"success", 200, `{"results":[{"id":"project"}]}`},
			{"unauthorized", 401, ""},
			{"forbidden", 403, ""},
			{"rate limited", 429, ""},
			{"service error", 503, ""},
			{"unexpected success code", 202, `{}`},
			{"redirect", 307, ""},
			{"malformed", 200, "not JSON"},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				calls := 0
				hc := &http.Client{Transport: atlasTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					require.LessOrEqual(t, calls, 2)
					h := make(http.Header)
					status, body := tc.status, tc.body
					if calls == 1 && method == "service-account" {
						require.Equal(t, http.MethodPost, r.Method)
						require.Equal(t, BaseURL+"/api/oauth/token", r.URL.String())
						id, secret, ok := r.BasicAuth()
						require.True(t, ok)
						require.Equal(t, "id", id)
						require.Equal(t, "raw-secret", secret)
						require.Equal(t, "client_credentials", r.FormValue("grant_type"))
						status, body = 200, `{"token_type":"Bearer","access_token":"short-lived"}`
					} else {
						require.Equal(t, http.MethodGet, r.Method)
						require.Equal(t, BaseURL+"/api/atlas/v2/groups", r.URL.String())
						auth := r.Header.Get("Authorization")
						require.NotContains(t, auth, "raw-secret")
						switch {
						case calls == 1:
							require.Empty(t, auth)
							status, body = 401, ""
							h.Set("WWW-Authenticate", `Digest realm="Atlas", nonce="nonce", qop="auth"`)
						case method == "digest":
							require.Contains(t, auth, `Digest username="public"`)
							require.Contains(t, auth, `uri="/api/atlas/v2/groups"`)
						default:
							require.Equal(t, "Bearer short-lived", auth)
						}
					}
					h.Set("Location", "/redirected")
					return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				var c *Client
				if method == "service-account" {
					token, err := exchangeToken(t.Context(), atlasHTTPClient(hc), "id", "raw-secret")
					require.NoError(t, err)
					c = NewBearerClient(token, hc)
				} else {
					c = NewDigestClient("public", "raw-secret", hc)
				}
				projects, err := c.ListProjects(t.Context())
				require.Equal(t, 2, calls)
				switch tc.name {
				case "success":
					require.NoError(t, err)
					require.Len(t, projects, 1)
					require.Equal(t, "project", projects[0].GroupID)
				case "unauthorized":
					require.ErrorIs(t, err, ErrUnauthorized)
				default:
					require.Error(t, err)
					require.NotErrorIs(t, err, ErrUnauthorized)
				}
			})
		}
	}
}

func TestTokenExchangeErrors(t *testing.T) {
	for _, tc := range []struct {
		status   int
		body     string
		rejected bool
	}{
		{401, "", true}, {400, `{"error":"invalid_client"}`, true},
		{400, `{"error":"invalid_request"}`, false}, {429, `{"error":"invalid_client"}`, false},
		{200, `{}`, false}, {200, `{"token_type":"Basic","access_token":"unexpected"}`, false},
		{200, "truncated", false}, {307, "", false},
	} {
		client := atlasHTTPClient(&http.Client{Transport: atlasTransport(func(r *http.Request) (*http.Response, error) {
			require.Equal(t, "/api/oauth/token", r.URL.Path)
			return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": {"/unsafe"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})})
		token, err := exchangeToken(t.Context(), client, "id", "raw-secret")
		require.Empty(t, token)
		require.Error(t, err)
		if tc.rejected {
			require.ErrorIs(t, err, ErrUnauthorized)
		} else {
			require.NotErrorIs(t, err, ErrUnauthorized)
		}
	}
}

func TestDigestPairingUsesCurrentOccurrence(t *testing.T) {
	const key = "2c130c23-e6b6-4da8-a93f-a8bf33218830"
	pub, _, ok := ExtractDigestCredentials(&types.Match{Snippet: types.Snippet{
		Before: []byte("public_key=aaaaaaaa\n" + key + "\npublic_key=bbbbbbbb\n"), Matching: []byte(key),
	}})
	require.True(t, ok)
	require.Equal(t, "bbbbbbbb", pub)
}
