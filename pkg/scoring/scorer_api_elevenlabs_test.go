package scoring_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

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

func TestElevenLabsScore_PaidWithClonedVoices(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_paid.json"),
		200,
		loadFixture(t, "elevenlabs_voices_with_cloned.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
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

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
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

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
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

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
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

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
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

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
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

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_revoked")})

	assert.Equal(t, 5, score.Final, "revoked key: set_score 5")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "revoked-key"))
}

func TestElevenLabsScore_ScopedKey_Voices403(t *testing.T) {
	srv := elevenLabsServer(t, 200,
		loadFixture(t, "elevenlabs_subscription_paid.json"),
		403,
		[]byte(`{"detail":{"status":"missing_permissions","message":"Insufficient permissions"}}`))
	defer srv.Close()

	yaml := loadScorerYAML(t, "elevenlabs.yaml", map[string]string{
		"https://api.elevenlabs.io": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.elevenlabs.1", 55,
		map[string][]byte{"token": []byte("sk_scoped")})

	assert.Equal(t, 70, score.Final, "scoped key with 403 on voices: 55 + 15 = 70, no voice penalty")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "paid-tier"))
	assert.False(t, slices.Contains(names, "has-cloned-voices"))
	assert.False(t, slices.Contains(names, "revoked-key"))
}
