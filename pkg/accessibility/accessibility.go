// Package accessibility resolves and applies code-visibility modifiers to
// finding scores. It is shared between the CLI (cmd/titus) and the
// programmatic API (titus.go).
package accessibility

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/types"
)

// Accessibility represents the determined or user-specified visibility of the
// code being scanned. Private code receives a score penalty because a secret
// found there is not world-readable and therefore less immediately dangerous.
type Accessibility int

const (
	Auto    Accessibility = iota // detect at startup; defaults to Private on failure
	Public                       // code is world-readable; no score penalty
	Private                      // code is NOT world-readable; score penalty applied
)

// Penalty is the delta applied to all finding scores when code is private.
const Penalty = -25

// ModifierName is the audit-trail name shown in Score.Applied.
const ModifierName = "code-accessibility"

// API base URLs — overridable in tests.
var (
	gitlabAPIBase    = "https://gitlab.com/api/v4"
	bitbucketAPIBase = "https://api.bitbucket.org/2.0"
)

// githubRepoPattern matches "github.com/owner/repo" (with or without .git suffix).
var githubRepoPattern = regexp.MustCompile(`github\.com[:/]([^/]+)/([^/.]+?)(?:\.git)?$`)

// gitlabRepoPattern matches "gitlab.com/owner/repo" or nested groups like
// "gitlab.com/group/subgroup/repo" (with or without .git suffix).
var gitlabRepoPattern = regexp.MustCompile(`gitlab\.com[:/](.+?)(?:\.git)?$`)

// bitbucketRepoPattern matches "bitbucket.org/workspace/repo" (with or without .git suffix).
var bitbucketRepoPattern = regexp.MustCompile(`bitbucket\.org[:/]([^/]+)/([^/.]+?)(?:\.git)?$`)

// GitHubRepoPattern returns the compiled regular expression used to extract
// owner and repo from a GitHub remote URL. Exported for CLI wrapper use.
func GitHubRepoPattern() *regexp.Regexp {
	return githubRepoPattern
}

// Resolve returns the actual Public or Private value given the mode string
// ("public", "private", "auto"), target directory, and optional SCM token.
// Always returns Public or Private (never Auto). An empty target names no
// repository, so "auto" resolves it to Private.
func Resolve(mode, target, token string) Accessibility {
	switch strings.ToLower(mode) {
	case "public":
		return Public
	case "private":
		return Private
	}
	// "auto": try to detect
	return detectAccessibility(target, token)
}

// ResolveRemote is Resolve for a repository known by its remote URL rather
// than a local checkout, such as one titus clones itself: "auto" checks
// remoteURL directly.
func ResolveRemote(mode, remoteURL, token string) Accessibility {
	switch strings.ToLower(mode) {
	case "public":
		return Public
	case "private":
		return Private
	}
	return detectRemoteAccessibility(remoteURL, token)
}

// detectAccessibility inspects the git remote of target to determine visibility.
// Falls back to Private on any error (conservative default).
func detectAccessibility(target, token string) Accessibility {
	if target == "" {
		// No repository to inspect. git run with no directory would read
		// the remote of the working directory, which was not scanned.
		return Private
	}
	remoteURL, err := enum.RemoteURL(context.Background(), target)
	if err != nil {
		// Not a git repo or no remote — assume private
		return Private
	}
	return detectRemoteAccessibility(remoteURL, token)
}

// detectRemoteAccessibility determines the visibility of the repository at
// remoteURL. Falls back to Private on any error (conservative default).
// Detection is attempted in order: GitHub → GitLab → Bitbucket.
func detectRemoteAccessibility(remoteURL, token string) Accessibility {
	// GitHub
	if m := githubRepoPattern.FindStringSubmatch(remoteURL); m != nil {
		tok := token
		if tok == "" {
			tok = os.Getenv("GITHUB_TOKEN")
		}
		isPrivate, err := githubRepoIsPrivate(m[1], m[2], tok)
		if err != nil {
			// The error carries the repo's own remote URL; escape it (R6-3).
			fmt.Fprintf(os.Stderr, "[info] could not determine repo accessibility via GitHub API (%s); assuming private\n", types.SanitizeDisplay(err.Error()))
			return Private
		}
		if isPrivate {
			return Private
		}
		return Public
	}

	// GitLab
	if m := gitlabRepoPattern.FindStringSubmatch(remoteURL); m != nil {
		tok := token
		if tok == "" {
			tok = os.Getenv("GITLAB_TOKEN")
		}
		isPrivate, err := gitlabRepoIsPrivate(m[1], tok)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[info] could not determine repo accessibility via GitLab API (%s); assuming private\n", types.SanitizeDisplay(err.Error())) // R6-3
			return Private
		}
		if isPrivate {
			return Private
		}
		return Public
	}

	// Bitbucket
	if m := bitbucketRepoPattern.FindStringSubmatch(remoteURL); m != nil {
		tok := token
		if tok == "" {
			tok = os.Getenv("BITBUCKET_TOKEN")
		}
		isPrivate, err := bitbucketRepoIsPrivate(m[1], m[2], tok)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[info] could not determine repo accessibility via Bitbucket API (%s); assuming private\n", types.SanitizeDisplay(err.Error())) // R6-3
			return Private
		}
		if isPrivate {
			return Private
		}
		return Public
	}

	// Unknown hosting platform — assume private
	return Private
}

// githubRepoIsPrivate queries the GitHub REST API to check whether the given
// repo is private. An empty token causes an unauthenticated request (works for
// public repos; private repos will return 404 — treated conservatively as private).
func githubRepoIsPrivate(owner, repo, token string) (bool, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s", owner, repo)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return true, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return true, fmt.Errorf("GitHub API request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// 404 without auth = private repo (or doesn't exist); either way, private
		return true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("GitHub API returned %d", resp.StatusCode)
	}

	var payload struct {
		Private bool `json:"private"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return true, fmt.Errorf("GitHub API response: %w", err)
	}
	return payload.Private, nil
}

// gitlabRepoIsPrivate queries the GitLab REST API to check whether the given
// repo path (e.g. "group/subgroup/repo") is private. An empty token causes an
// unauthenticated request. "internal" visibility is treated as private because
// it is only visible to authenticated GitLab members, not the public.
// 401 Unauthorized is also treated as private.
func gitlabRepoIsPrivate(repoPath, token string) (bool, error) {
	// URL-encode the path: "group/subgroup/repo" → "group%2Fsubgroup%2Frepo"
	// We must use url.URL with RawPath to prevent Go's HTTP transport from
	// normalizing %2F back to / before sending the request.
	cleanPath := strings.TrimPrefix(repoPath, "/")
	encoded := strings.ReplaceAll(cleanPath, "/", "%2F")
	rawPath := "/api/v4/projects/" + encoded
	// Path uses the decoded form so url.URL is internally consistent.
	decodedPath := "/api/v4/projects/" + cleanPath

	base, err := url.Parse(gitlabAPIBase)
	if err != nil {
		return true, fmt.Errorf("GitLab API base URL: %w", err)
	}
	base.Path = decodedPath
	base.RawPath = rawPath

	req, err := http.NewRequest(http.MethodGet, base.String(), nil)
	if err != nil {
		return true, err
	}
	// Restore RawPath after NewRequest parses the URL (NewRequest may clear it).
	req.URL.Path = decodedPath
	req.URL.RawPath = rawPath

	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("PRIVATE-TOKEN", token)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return true, fmt.Errorf("GitLab API request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized {
		// not found or forbidden = private
		return true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("GitLab API returned %d", resp.StatusCode)
	}

	var payload struct {
		Visibility string `json:"visibility"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return true, fmt.Errorf("GitLab API response: %w", err)
	}
	// "internal" = only GitLab members, not truly public → treat as private
	return payload.Visibility != "public", nil
}

// bitbucketRepoIsPrivate queries the Bitbucket REST API to check whether the
// given workspace/repoSlug is private. An empty token causes an unauthenticated
// request. 403 Forbidden is treated as private.
func bitbucketRepoIsPrivate(workspace, repoSlug, token string) (bool, error) {
	url := fmt.Sprintf("%s/repositories/%s/%s", bitbucketAPIBase, workspace, repoSlug)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return true, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return true, fmt.Errorf("bitbucket API request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("bitbucket API returned %d", resp.StatusCode)
	}

	var payload struct {
		IsPrivate bool `json:"is_private"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return true, fmt.Errorf("bitbucket API response: %w", err)
	}
	return payload.IsPrivate, nil
}

// Apply applies the private-code score penalty to a finding's Score in-place.
// It appends a ScoreModifier entry and re-clamps the Final score.
// Must be called AFTER engine.Score() so it appears last in Applied.
func Apply(score *types.Score) {
	if score == nil {
		return
	}
	score.Applied = append(score.Applied, types.ScoreModifier{
		Name:     ModifierName,
		Scorer:   "scan-context",
		Kind:     "delta",
		Value:    Penalty,
		Priority: 0,
	})
	score.Final += Penalty
	if score.Final < 0 {
		score.Final = 0
	}
	if score.Final > 100 {
		score.Final = 100
	}
	score.SuggestedSeverity = types.SeverityForScore(score.Final)
}
