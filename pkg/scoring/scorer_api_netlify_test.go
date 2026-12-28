package scoring_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func netlifyServer(t *testing.T, sitesStatus int, sitesBody []byte,
	accountsStatus int, accountsBody []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/sites":
			w.WriteHeader(sitesStatus)
			_, _ = w.Write(sitesBody)
		case "/api/v1/accounts":
			w.WriteHeader(accountsStatus)
			_, _ = w.Write(accountsBody)
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestNetlifyScore_ManySitesWithTeam(t *testing.T) {
	srv := netlifyServer(t,
		200, loadFixture(t, "netlify_sites_many.json"),
		200, loadFixture(t, "netlify_accounts_with_team.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.1", 75,
		map[string][]byte{"token": []byte("abc123")})

	assert.Equal(t, 95, score.Final, "sites + team + many: 75 + 10 + 5 + 5 = 95")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "has-sites"))
	assert.True(t, slices.Contains(names, "has-team-membership"))
	assert.True(t, slices.Contains(names, "many-sites"))
	assert.False(t, slices.Contains(names, "no-sites"))
	assert.False(t, slices.Contains(names, "revoked-key"))
}

func TestNetlifyScore_FewSitesWithTeam(t *testing.T) {
	srv := netlifyServer(t,
		200, loadFixture(t, "netlify_sites_few.json"),
		200, loadFixture(t, "netlify_accounts_with_team.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.1", 75,
		map[string][]byte{"token": []byte("abc123")})

	assert.Equal(t, 90, score.Final, "sites + team: 75 + 10 + 5 = 90")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "has-sites"))
	assert.True(t, slices.Contains(names, "has-team-membership"))
	assert.False(t, slices.Contains(names, "many-sites"))
}

func TestNetlifyScore_ManySitesNoTeam(t *testing.T) {
	srv := netlifyServer(t,
		200, loadFixture(t, "netlify_sites_many.json"),
		200, loadFixture(t, "netlify_accounts_personal_only.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.1", 75,
		map[string][]byte{"token": []byte("abc123")})

	assert.Equal(t, 90, score.Final, "sites + many: 75 + 10 + 5 = 90")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "has-sites"))
	assert.True(t, slices.Contains(names, "many-sites"))
	assert.False(t, slices.Contains(names, "has-team-membership"))
}

func TestNetlifyScore_FewSitesNoTeam(t *testing.T) {
	srv := netlifyServer(t,
		200, loadFixture(t, "netlify_sites_few.json"),
		200, loadFixture(t, "netlify_accounts_personal_only.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.1", 75,
		map[string][]byte{"token": []byte("abc123")})

	assert.Equal(t, 85, score.Final, "sites only: 75 + 10 = 85")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "has-sites"))
	assert.False(t, slices.Contains(names, "has-team-membership"))
	assert.False(t, slices.Contains(names, "many-sites"))
	assert.False(t, slices.Contains(names, "no-sites"))
}

func TestNetlifyScore_NoSites(t *testing.T) {
	srv := netlifyServer(t,
		200, loadFixture(t, "netlify_sites_empty.json"),
		200, loadFixture(t, "netlify_accounts_personal_only.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.1", 75,
		map[string][]byte{"token": []byte("abc123")})

	assert.Equal(t, 65, score.Final, "no sites: 75 - 10 = 65")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "no-sites"))
	assert.False(t, slices.Contains(names, "has-sites"))
	assert.False(t, slices.Contains(names, "many-sites"))
}

func TestNetlifyScore_RevokedKey(t *testing.T) {
	errBody := []byte(`{"code":401,"message":"Access denied"}`)
	srv := netlifyServer(t,
		401, errBody,
		401, errBody)
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.1", 75,
		map[string][]byte{"token": []byte("revoked123")})

	assert.Equal(t, 5, score.Final, "revoked key: set_score 5")
	names := appliedNames(score)
	assert.True(t, slices.Contains(names, "revoked-key"))
}

func TestNetlifyScore_RuleID2(t *testing.T) {
	srv := netlifyServer(t,
		200, loadFixture(t, "netlify_sites_few.json"),
		200, loadFixture(t, "netlify_accounts_personal_only.json"))
	defer srv.Close()

	yaml := loadScorerYAML(t, "netlify.yaml", map[string]string{
		"https://api.netlify.com": srv.URL,
	})
	score := scoreWithYAML(t, yaml, "kingfisher.netlify.2", 75,
		map[string][]byte{"token": []byte("abc123")})

	assert.Equal(t, 85, score.Final, "rule .2 scores same as .1: 75 + 10 = 85")
}
