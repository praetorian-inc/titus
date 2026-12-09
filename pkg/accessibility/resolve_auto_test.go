package accessibility

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S3: Resolve "auto" reads the remote through enum.RemoteURL and falls back
// to Private whenever there is no remote to check. These cases make no
// network call: there is no URL for a platform API to match.

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
}

func gitRun(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("git", args...).CombinedOutput()
	require.NoError(t, err, string(out))
}

// A repository with no origin is Private, also when GIT_DIR names another
// repository whose origin is on GitHub.
func TestResolve_AutoNoRemoteIsPrivate(t *testing.T) {
	requireGit(t)
	dir, decoy := t.TempDir(), t.TempDir()
	gitRun(t, "init", "-q", dir)
	gitRun(t, "init", "-q", decoy)
	gitRun(t, "-C", decoy, "remote", "add", "origin", "https://git.example.invalid/decoy/other.git")

	assert.Equal(t, Private, Resolve("auto", dir, ""))
	t.Setenv("GIT_DIR", filepath.Join(decoy, ".git"))
	assert.Equal(t, Private, Resolve("auto", dir, ""))
}

// A directory that is not a git repository is Private.
func TestResolve_AutoNotARepoIsPrivate(t *testing.T) {
	requireGit(t)
	assert.Equal(t, Private, Resolve("auto", t.TempDir(), ""))
}

// An origin on a host with no platform API is Private.
func TestResolve_AutoUnknownHostIsPrivate(t *testing.T) {
	requireGit(t)
	dir := t.TempDir()
	gitRun(t, "init", "-q", dir)
	gitRun(t, "-C", dir, "remote", "add", "origin", "https://git.example.invalid/acme/app.git")
	assert.Equal(t, Private, Resolve("auto", dir, ""))
}

// gitlabVisibility points the GitLab API at a local server that reports
// every project with the given visibility, and returns the request paths it
// saw.
func gitlabVisibility(t *testing.T, visibility string) *[]string {
	t.Helper()
	t.Setenv("GITLAB_TOKEN", "")
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"visibility":"` + visibility + `"}`))
	}))
	t.Cleanup(srv.Close)
	orig := gitlabAPIBase
	gitlabAPIBase = srv.URL
	t.Cleanup(func() { gitlabAPIBase = orig })
	return &paths
}

// An empty target names no repository, so auto is Private. It must not read
// the remote of whatever checkout the process happens to run in (S3, Asana
// and Google Drive scans pass no target).
func TestResolve_AutoEmptyTargetIgnoresWorkingDirectory(t *testing.T) {
	requireGit(t)
	paths := gitlabVisibility(t, "public")
	dir := t.TempDir()
	gitRun(t, "init", "-q", dir)
	gitRun(t, "-C", dir, "remote", "add", "origin", "https://gitlab.com/acme/app.git")
	require.Equal(t, Public, Resolve("auto", dir, ""), "the checkout itself is public")
	*paths = nil

	t.Chdir(dir)
	assert.Equal(t, Private, Resolve("auto", "", ""))
	assert.Empty(t, *paths, "no platform API call for an empty target")
}

// ResolveRemote checks the remote URL it is given, for a repository with no
// local checkout (one titus clones itself).
func TestResolveRemote(t *testing.T) {
	paths := gitlabVisibility(t, "public")
	assert.Equal(t, Public, ResolveRemote("auto", "https://gitlab.com/acme/app.git", ""))
	assert.Equal(t, []string{"/api/v4/projects/acme%2Fapp"}, *paths)

	assert.Equal(t, Private, ResolveRemote("private", "https://gitlab.com/acme/app.git", ""))
	assert.Equal(t, Public, ResolveRemote("public", "https://git.example.invalid/acme/app.git", ""))
	assert.Equal(t, Private, ResolveRemote("auto", "https://git.example.invalid/acme/app.git", ""))
	assert.Equal(t, Private, ResolveRemote("auto", "", ""))
}

func TestResolveRemote_PrivateProject(t *testing.T) {
	gitlabVisibility(t, "private")
	assert.Equal(t, Private, ResolveRemote("auto", "https://gitlab.com/acme/app.git", ""))
}
