package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseRepoURL(t *testing.T) {
	cases := []struct {
		target   string
		platform string
		owner    string
		repo     string
	}{
		{"github.com/owner/repo", "github", "owner", "repo"},
		{"https://github.com/owner/repo", "github", "owner", "repo"},
		{"https://github.com/owner/repo.git", "github", "owner", "repo"},
		{"https://github.com/owner/repo.git/", "github", "owner", "repo"},
		{"https://github.com/owner/repo/tree/main/docs", "github", "owner", "repo"},
		// A query or fragment copied from the browser is not part of the path.
		{"https://github.com/owner/repo?tab=readme-ov-file", "github", "owner", "repo"},
		{"https://github.com/owner/repo#readme", "github", "owner", "repo"},
		{"gitlab.com/namespace/project", "gitlab", "namespace", "project"},
		{"https://gitlab.com/namespace/project", "gitlab", "namespace", "project"},
		{"https://gitlab.com/namespace/project/-/tree/main", "gitlab", "namespace", "project"},
		// GitLab projects can sit in nested subgroups.
		{"https://gitlab.com/group/subgroup/project", "gitlab", "group/subgroup", "project"},
		{"https://gitlab.com/group/sub/deeper/project.git", "gitlab", "group/sub/deeper", "project"},
		{"https://gitlab.com/group/subgroup/project/-/blob/main/README.md", "gitlab", "group/subgroup", "project"},
		{"https://gitlab.com/group/subgroup/project/-/", "gitlab", "group/subgroup", "project"},
		// Older page URLs have no "/-/", but "tree", "blob" and the like are
		// reserved, so no subgroup or project can have that name.
		{"https://gitlab.com/group/project/tree/main", "gitlab", "group", "project"},
		{"https://gitlab.com/group/subgroup/project/blob/main/README.md", "gitlab", "group/subgroup", "project"},
		// The names are reserved below the top level only.
		{"https://gitlab.com/tree/project", "gitlab", "tree", "project"},
	}
	for _, c := range cases {
		t.Run(c.target, func(t *testing.T) {
			rt, ok := parseRepoURL(c.target)
			if !assert.True(t, ok) {
				return
			}
			assert.Equal(t, repoTarget{
				Platform: c.platform,
				Owner:    c.owner,
				Repo:     c.repo,
				FullPath: c.owner + "/" + c.repo,
			}, rt)
		})
	}
}

func TestParseRepoURL_NotARepo(t *testing.T) {
	for _, target := range []string{
		"./local/dir",
		"/abs/path/to/repo",
		"github.com/owner",
		"https://bitbucket.org/owner/repo",
		"https://gitlab.com/group/-/settings",
		"https://gitlab.com/group//project",
	} {
		_, ok := parseRepoURL(target)
		assert.False(t, ok, "target %q", target)
	}
}
