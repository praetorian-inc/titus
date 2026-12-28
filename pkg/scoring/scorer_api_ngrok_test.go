package scoring_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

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

func TestNgrokScore_ActiveWithDomainsAndAddrs(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_active.json"),
		200, loadFixture(t, "ngrok_reserved_domains_present.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_present.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 90, score.Final, "active + domains + addrs: 70 + 10 + 5 + 5 = 90")
	names := appliedNames(score)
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

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 85, score.Final, "active + domains: 70 + 10 + 5 = 85")
	names := appliedNames(score)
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

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 80, score.Final, "active, no reserved: 70 + 10 = 80")
	names := appliedNames(score)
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

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 70, score.Final, "no active + domains + addrs: 70 - 10 + 5 + 5 = 70")
	names := appliedNames(score)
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

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 60, score.Final, "no active, no reserved: 70 - 10 = 60")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "no-active-endpoints"))
	assert.False(t, slices.Contains(names, "has-active-endpoints"))
	assert.False(t, slices.Contains(names, "has-reserved-domains"))
	assert.False(t, slices.Contains(names, "has-reserved-addrs"))
}

// Free accounts get one auto-provisioned .ngrok-free.dev domain (is_dev: true).
// The modifier threshold is >= 2 so this single dev domain must NOT fire.
func TestNgrokScore_ActiveWithDevDomainOnly(t *testing.T) {
	srv := ngrokServer(t,
		200, loadFixture(t, "ngrok_endpoints_active.json"),
		200, loadFixture(t, "ngrok_reserved_domains_dev_only.json"),
		200, loadFixture(t, "ngrok_reserved_addrs_empty.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_test123")})

	assert.Equal(t, 80, score.Final, "active + dev domain only: 70 + 10 = 80, no domain bonus")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "has-active-endpoints"))
	assert.False(t, slices.Contains(names, "has-reserved-domains"))
}

func TestNgrokScore_RevokedKey(t *testing.T) {
	errBody := []byte(`{"error_code":101,"status_code":401,"msg":"authentication failed"}`)
	srv := ngrokServer(t,
		401, errBody,
		401, errBody,
		401, errBody)
	defer srv.Close()

	yaml := loadScorerYAML(t, "ngrok.yaml", map[string]string{
		"https://api.ngrok.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.ngrok.1", 70,
		map[string][]byte{"token": []byte("ak_revoked")})

	assert.Equal(t, 5, score.Final, "revoked key: set_score 5")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "revoked-key"))
}
