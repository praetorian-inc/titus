package scoring_test

// Integration tests for the ElevenLabs scorer (elevenlabs.yaml).
// These drive the full scoring engine against realistic API response
// fixtures, verifying the score math from the YAML header comment.
//
// API documentation references:
//
//   GET /v1/user/subscription (tier field, character limits):
//     https://elevenlabs.io/docs/api-reference/user/subscription/get
//
//   GET /v1/voices (voice list with category field):
//     https://elevenlabs.io/docs/api-reference/voices/get-all

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
)

// elevenLabsServer returns a test server that routes /v1/user/subscription
// and /v1/voices to different fixture responses.
func elevenLabsServer(t *testing.T, subStatus int, subBody []byte, voicesStatus int, voicesBody []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/user/subscription":
			w.WriteHeader(subStatus)
			_, _ = w.Write(subBody)
		case "/v1/voices":
			w.WriteHeader(voicesStatus)
			_, _ = w.Write(voicesBody)
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// elevenLabsYAML builds inline scorer YAML pointing both endpoints at srv.
func elevenLabsYAML(srvURL string) string {
	return fmt.Sprintf(`
scorers:
  - name: elevenlabs-key-scope
    rule_ids:
      - kingfisher.elevenlabs.1
    modifiers:
      - name: paid-tier
        priority: 90
        http: &elevenlabs_sub
          method: GET
          url: %[1]s/v1/user/subscription
          auth:
            type: header
            header_name: xi-api-key
            secret_group: "token"
        fires_when:
          negative: true
          json_path_equals:
            path: ".tier"
            value: "free"
        delta: 15
      - name: enterprise-tier
        priority: 85
        http: *elevenlabs_sub
        fires_when:
          json_path_equals:
            path: ".tier"
            value: "enterprise"
        delta: 5
      - name: has-cloned-voices
        priority: 80
        http: &elevenlabs_voices
          method: GET
          url: %[1]s/v1/voices
          auth:
            type: header
            header_name: xi-api-key
            secret_group: "token"
        fires_when:
          response_body_contains: '"cloned"'
        delta: 10
      - name: free-tier
        priority: 70
        http: *elevenlabs_sub
        fires_when:
          json_path_equals:
            path: ".tier"
            value: "free"
        delta: -15
      - name: revoked-key
        priority: 10
        http: *elevenlabs_sub
        fires_when:
          status_code: 401
        set_score: 5
`, srvURL)
}

// appliedNames extracts modifier names from a Score's Applied list.
func appliedNames(score *types.Score) []string {
	names := make([]string, len(score.Applied))
	for i, m := range score.Applied {
		names[i] = m.Name
	}
	return names
}

func TestElevenLabsScore_PaidWithClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_paid.json"),
		200,
		loadFixture(t, "elevenlabs_voices_with_cloned.json"))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_test")})

	assert.Equal(t, 80, score.Final, "paid + cloned voices: 55 + 15 + 10 = 80")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "paid-tier"))
	assert.True(t, slices.Contains(names, "has-cloned-voices"))
	assert.False(t, slices.Contains(names, "free-tier"))
	assert.False(t, slices.Contains(names, "enterprise-tier"))
	assert.False(t, slices.Contains(names, "revoked-key"))
}

func TestElevenLabsScore_PaidNoClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_paid.json"),
		200,
		loadFixture(t, "elevenlabs_voices_premade_only.json"))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_test")})

	assert.Equal(t, 70, score.Final, "paid + no cloned: 55 + 15 = 70")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "paid-tier"))
	assert.False(t, slices.Contains(names, "has-cloned-voices"))
}

func TestElevenLabsScore_EnterpriseWithClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_enterprise.json"),
		200,
		loadFixture(t, "elevenlabs_voices_with_cloned.json"))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_test")})

	assert.Equal(t, 85, score.Final, "enterprise + cloned: 55 + 15 + 5 + 10 = 85")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "paid-tier"))
	assert.True(t, slices.Contains(names, "enterprise-tier"))
	assert.True(t, slices.Contains(names, "has-cloned-voices"))
	assert.False(t, slices.Contains(names, "free-tier"))
	assert.False(t, slices.Contains(names, "revoked-key"))
}

func TestElevenLabsScore_EnterpriseNoClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_enterprise.json"),
		200,
		loadFixture(t, "elevenlabs_voices_premade_only.json"))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_test")})

	assert.Equal(t, 75, score.Final, "enterprise + no cloned: 55 + 15 + 5 = 75")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "paid-tier"))
	assert.True(t, slices.Contains(names, "enterprise-tier"))
	assert.False(t, slices.Contains(names, "has-cloned-voices"))
}

func TestElevenLabsScore_FreeWithClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_free.json"),
		200,
		loadFixture(t, "elevenlabs_voices_with_cloned.json"))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_test")})

	assert.Equal(t, 50, score.Final, "free + cloned: 55 - 15 + 10 = 50")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "free-tier"))
	assert.True(t, slices.Contains(names, "has-cloned-voices"))
	assert.False(t, slices.Contains(names, "paid-tier"))
}

func TestElevenLabsScore_FreeNoClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_free.json"),
		200,
		loadFixture(t, "elevenlabs_voices_premade_only.json"))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_test")})

	assert.Equal(t, 40, score.Final, "free + no cloned: 55 - 15 = 40")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "free-tier"))
	assert.False(t, slices.Contains(names, "paid-tier"))
	assert.False(t, slices.Contains(names, "has-cloned-voices"))
}

func TestElevenLabsScore_RevokedKey(t *testing.T) {
	srv := elevenLabsServer(t, 401,
		[]byte(`{"detail":{"status":"unauthorized","message":"Invalid API key"}}`),
		401,
		[]byte(`{"detail":{"status":"unauthorized","message":"Invalid API key"}}`))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_revoked")})

	assert.Equal(t, 5, score.Final, "revoked key: set_score 5")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "revoked-key"))
}

// Scoped keys may return 200 on /v1/user/subscription but 403 on
// /v1/voices when missing the voices_read permission. The cloned-voices
// modifier must NOT fire and the score must stay at the subscription-only
// value — no false penalty from a negated body-contains on an error response.
func TestElevenLabsScore_ScopedKey_Voices403(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_paid.json"),
		403,
		[]byte(`{"detail":{"status":"missing_permissions","message":"Insufficient permissions"}}`))
	defer srv.Close()

	score := scoreWithYAML(t, elevenLabsYAML(srv.URL),
		"kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_scoped")})

	assert.Equal(t, 70, score.Final, "scoped key with 403 on voices: 55 + 15 = 70, no voice penalty")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "paid-tier"))
	assert.False(t, slices.Contains(names, "has-cloned-voices"))
	assert.False(t, slices.Contains(names, "revoked-key"))
}
