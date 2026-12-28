package scoring_test

// Integration tests for the Ngrok scorer (ngrok.yaml).
// These drive the full scoring engine against realistic API response
// fixtures, verifying the score math from the YAML header comment.
//
// API documentation references:
//
//   GET /endpoints (active tunnel endpoints):
//     https://ngrok.com/docs/api/resources/endpoints/
//
//   GET /reserved_domains (custom domain reservations):
//     https://ngrok.com/docs/api/resources/reserved-domains/
//
//   GET /reserved_addrs (TCP address reservations):
//     https://ngrok.com/docs/api/resources/reserved-addrs/

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
)

// ngrokServer returns a test server that routes /endpoints,
// /reserved_domains, and /reserved_addrs to different fixtures.
func ngrokServer(t *testing.T, endpointsStatus int, endpointsBody []byte,
	domainsStatus int, domainsBody []byte,
	addrsStatus int, addrsBody []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/endpoints":
			w.WriteHeader(endpointsStatus)
			_, _ = w.Write(endpointsBody)
		case "/reserved_domains":
			w.WriteHeader(domainsStatus)
			_, _ = w.Write(domainsBody)
		case "/reserved_addrs":
			w.WriteHeader(addrsStatus)
			_, _ = w.Write(addrsBody)
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// ngrokYAML builds inline scorer YAML pointing all endpoints at srv.
func ngrokYAML(srvURL string) string {
	return fmt.Sprintf(`
scorers:
  - name: ngrok-key-scope
    rule_ids:
      - kingfisher.ngrok.1
    modifiers:
      - name: has-active-endpoints
        priority: 90
        http: &ngrok_endpoints
          method: GET
          url: %[1]s/endpoints
          auth:
            type: bearer
            secret_group: "token"
          headers:
            - name: ngrok-version
              value: "2"
        fires_when:
          json_array_length_gte:
            path: ".endpoints"
            value: 1
        delta: 10
      - name: has-reserved-domains
        priority: 85
        http: &ngrok_domains
          method: GET
          url: %[1]s/reserved_domains
          auth:
            type: bearer
            secret_group: "token"
          headers:
            - name: ngrok-version
              value: "2"
        fires_when:
          json_array_length_gte:
            path: ".reserved_domains"
            value: 1
        delta: 5
      - name: has-reserved-addrs
        priority: 80
        http: &ngrok_addrs
          method: GET
          url: %[1]s/reserved_addrs
          auth:
            type: bearer
            secret_group: "token"
          headers:
            - name: ngrok-version
              value: "2"
        fires_when:
          json_array_length_gte:
            path: ".reserved_addrs"
            value: 1
        delta: 5
      - name: no-active-endpoints
        priority: 70
        http: *ngrok_endpoints
        fires_when:
          negative: true
          json_array_length_gte:
            path: ".endpoints"
            value: 1
        delta: -10
      - name: revoked-key
        priority: 10
        http: *ngrok_endpoints
        fires_when:
          status_code_in: [401, 403]
        set_score: 5
`, srvURL)
}

func ngrokAppliedNames(score *types.Score) []string {
	names := make([]string, len(score.Applied))
	for i, m := range score.Applied {
		names[i] = m.Name
	}
	return names
}

func TestNgrokScore_ActiveWithDomainsAndAddrs(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_active.json"),
		200, loadFixture(t, "ngrok_reserved_domains_present.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_present.json"))
	defer srv.Close()

	score := scoreWithYAML(t, ngrokYAML(srv.URL),
		"kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 90, score.Final, "active + domains + addrs: 70 + 10 + 5 + 5 = 90")
	names := ngrokAppliedNames(score)
	assert.True(t, slices.Contains(names, "has-active-endpoints"))
	assert.True(t, slices.Contains(names, "has-reserved-domains"))
	assert.True(t, slices.Contains(names, "has-reserved-addrs"))
	assert.False(t, slices.Contains(names, "no-active-endpoints"))
	assert.False(t, slices.Contains(names, "revoked-key"))
}

func TestNgrokScore_ActiveWithDomainsOnly(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_active.json"),
		200, loadFixture(t, "ngrok_reserved_domains_present.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_empty.json"))
	defer srv.Close()

	score := scoreWithYAML(t, ngrokYAML(srv.URL),
		"kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 85, score.Final, "active + domains: 70 + 10 + 5 = 85")
	names := ngrokAppliedNames(score)
	assert.True(t, slices.Contains(names, "has-active-endpoints"))
	assert.True(t, slices.Contains(names, "has-reserved-domains"))
	assert.False(t, slices.Contains(names, "has-reserved-addrs"))
}

func TestNgrokScore_ActiveNoReserved(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_active.json"),
		200, loadFixture(t, "ngrok_reserved_domains_empty.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_empty.json"))
	defer srv.Close()

	score := scoreWithYAML(t, ngrokYAML(srv.URL),
		"kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 80, score.Final, "active, no reserved: 70 + 10 = 80")
	names := ngrokAppliedNames(score)
	assert.True(t, slices.Contains(names, "has-active-endpoints"))
	assert.False(t, slices.Contains(names, "has-reserved-domains"))
	assert.False(t, slices.Contains(names, "has-reserved-addrs"))
}

func TestNgrokScore_NoActiveWithDomainsAndAddrs(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_empty.json"),
		200, loadFixture(t, "ngrok_reserved_domains_present.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_present.json"))
	defer srv.Close()

	score := scoreWithYAML(t, ngrokYAML(srv.URL),
		"kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 70, score.Final, "no active + domains + addrs: 70 - 10 + 5 + 5 = 70")
	names := ngrokAppliedNames(score)
	assert.True(t, slices.Contains(names, "no-active-endpoints"))
	assert.True(t, slices.Contains(names, "has-reserved-domains"))
	assert.True(t, slices.Contains(names, "has-reserved-addrs"))
	assert.False(t, slices.Contains(names, "has-active-endpoints"))
}

func TestNgrokScore_NoActiveNoReserved(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_empty.json"),
		200, loadFixture(t, "ngrok_reserved_domains_empty.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_empty.json"))
	defer srv.Close()

	score := scoreWithYAML(t, ngrokYAML(srv.URL),
		"kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 60, score.Final, "no active, no reserved: 70 - 10 = 60")
	names := ngrokAppliedNames(score)
	assert.True(t, slices.Contains(names, "no-active-endpoints"))
	assert.False(t, slices.Contains(names, "has-active-endpoints"))
	assert.False(t, slices.Contains(names, "has-reserved-domains"))
	assert.False(t, slices.Contains(names, "has-reserved-addrs"))
}

func TestNgrokScore_RevokedKey(t *testing.T) {
	errBody := []byte(`{"error_code":101,"status_code":401,"msg":"authentication failed"}`)
	srv := ngrokServer(t,
		401, errBody,
		401, errBody,
		401, errBody)
	defer srv.Close()

	score := scoreWithYAML(t, ngrokYAML(srv.URL),
		"kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_revoked")})

	assert.Equal(t, 5, score.Final, "revoked key: set_score 5")
	names := ngrokAppliedNames(score)
	assert.True(t, slices.Contains(names, "revoked-key"))
}
