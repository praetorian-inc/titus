package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestReportEarliestAcrossPathsAndBranches(t *testing.T) {
	b := newDSBuilder(t)
	b.match("blob", "same-value")
	early, late := b.nextCommit(), b.nextCommit()
	early.CommitterTimestamp = late.CommitterTimestamp.Add(-time.Hour)
	early.AuthorTimestamp = late.CommitterTimestamp.Add(time.Hour)
	late.AuthorTimestamp = early.CommitterTimestamp.Add(-time.Hour)
	b.addProv("blob", types.GitProvenance{
		RepoPath: "host/team/app", RemoteIdentity: true, Host: "host", BlobPath: "a", Commit: late,
		Locations: []types.GitLocation{{Path: "a", Commit: late}, {Path: "z", Commit: early}},
	})
	ds := b.done()
	for _, tc := range []struct {
		path string
		want *types.CommitMetadata
		n    int
	}{{"z", early, 2}, {"a", late, 1}} {
		args := []string{"report", "--datastore", ds, "--format", "json"}
		if tc.n == 1 {
			args = append(args, "--path", tc.path)
		}
		var got []jsonFinding
		require.NoError(t, json.Unmarshal([]byte(selRunOK(t, args...).stdout), &got))
		require.Len(t, got, 1)
		loc := got[0].EarliestLocations["host/team/app"]
		require.NotNil(t, loc)
		require.Equal(t, tc.want.CommitID, loc.Commit)
		require.True(t, loc.CommitDate.Equal(tc.want.CommitterTimestamp))
		require.Equal(t, tc.path, loc.Path)
		require.Len(t, got[0].Matches, 1)
		require.Equal(t, tc.path, got[0].Matches[0].FilePath)
		require.Len(t, got[0].Matches[0].Locations, tc.n)
	}
}

func TestReportEarliestPerRepositoryAcrossMatches(t *testing.T) {
	a := types.Occurrence{Kind: "git", Repository: "host/a", Path: "z", Commit: "b", CommitDate: reportCommitDate}
	b := a
	b.Path, b.Commit = "a", "c"
	other := a
	other.Repository, other.Commit = "host/b", "d"
	other.CommitDate = reportCommitDate.Add(time.Hour)
	s, findings, matches, rules := reportFixture(t, []types.Occurrence{a, other}, []types.Occurrence{b})
	for range 2 {
		var got []jsonFinding
		require.NoError(t, json.Unmarshal(renderJSON(t, s, findings, matches, rules), &got))
		require.Len(t, got, 1)
		first := got[0].EarliestLocations
		require.Len(t, first, 2)
		require.Equal(t, b.Commit, first[a.Repository].Commit)
		require.Equal(t, other.Commit, first[other.Repository].Commit)
		require.Equal(t, 3, len(got[0].Matches[0].Locations)+len(got[0].Matches[1].Locations))
		slices.Reverse(matches)
	}
}

func TestReportEarliestUnknownIsRepositoryScoped(t *testing.T) {
	known := types.Occurrence{Kind: "git", Repository: "host/a", Path: "z", Commit: "b", CommitDate: reportCommitDate}
	other := known
	other.Repository = "host/b"
	for _, missing := range []types.Occurrence{
		{Kind: "git", Repository: known.Repository, Path: "a", WorkingTree: true},
		{Kind: "git", Repository: known.Repository, Path: "a", Commit: "a"},
		{Kind: "git", Repository: known.Repository, Path: "a", CommitDate: reportCommitDate},
	} {
		s, findings, matches, rules := reportFixture(t, []types.Occurrence{known, other}, []types.Occurrence{missing})
		for range 2 {
			var got []jsonFinding
			require.NoError(t, json.Unmarshal(renderJSON(t, s, findings, matches, rules), &got))
			first := got[0].EarliestLocations
			require.Contains(t, first, known.Repository)
			require.Nil(t, first[known.Repository])
			require.NotNil(t, first[other.Repository])
			slices.Reverse(matches)
		}
	}
}

func TestReportEarliestLocalFoldersAndTruncation(t *testing.T) {
	b := newDSBuilder(t)
	b.match("shared", "marker")
	commit := b.nextCommit()
	one, two := filepath.Join(t.TempDir(), "one"), filepath.Join(t.TempDir(), "two")
	// Identical provenance keys: even the path and commit coincide. Rescans
	// must mark just the second checkout, and must not clear the flag.
	add := func(dir string, truncated bool) {
		b.addProv("shared", types.GitProvenance{
			RepoPath: ".", RepoRoot: dir, BlobPath: "f", Commit: commit,
			LocationsTruncated: truncated,
		})
	}
	add(one, false)
	add(two, false)
	add(two, true)
	add(two, false)
	ds := b.done()
	read := func(extra ...string) jsonFinding {
		t.Helper()
		args := append([]string{"report", "--datastore", ds, "--format", "json"}, extra...)
		var got []jsonFinding
		require.NoError(t, json.Unmarshal([]byte(selRunOK(t, args...).stdout), &got))
		require.Len(t, got, 1)
		require.Len(t, got[0].Matches, 1)
		return got[0]
	}
	one, two = filepath.ToSlash(one), filepath.ToSlash(two)
	all := read()
	require.Len(t, all.Matches[0].Locations, 2)
	require.Len(t, all.EarliestLocations, 2)
	require.NotNil(t, all.EarliestLocations[one])
	require.Equal(t, commit.CommitID, all.EarliestLocations[one].Commit)
	require.Contains(t, all.EarliestLocations, two)
	require.Nil(t, all.EarliestLocations[two])
	require.True(t, all.Matches[0].LocationsTruncated)
	only := read("--repo", one)
	require.Len(t, only.EarliestLocations, 1)
	require.NotNil(t, only.EarliestLocations[one])
	require.False(t, only.Matches[0].LocationsTruncated)
}

func TestReportEarliestSubdirectoryAndPathlessLocations(t *testing.T) {
	top := filepath.Join(t.TempDir(), "repo")
	root := filepath.Join(top, "sub")
	base := types.GitProvenance{RepoPath: ".", RepoRoot: root, RepoTop: top}
	history := base
	history.BlobPath = "sub/tracked"
	history.Commit = &types.CommitMetadata{CommitID: "c", CommitterTimestamp: reportCommitDate}
	for _, extra := range []types.GitLocation{{WorkingTree: true, Path: "untracked"}, {}} {
		base.Locations = []types.GitLocation{extra}
		for _, legacy := range []bool{false, true} {
			committed, unknown := types.OccurrencesOf(history), types.OccurrencesOf(base)
			if legacy {
				committed[0].LocalRepoRoot, unknown[0].LocalRepoRoot = "", ""
			}
			s, findings, matches, rules := reportFixture(t, committed, unknown)
			for range 2 {
				var got []jsonFinding
				require.NoError(t, json.Unmarshal(renderJSON(t, s, findings, matches, rules), &got))
				require.Len(t, got, 1)
				require.Equal(t, map[string]*jsonIntroduction{filepath.ToSlash(top): nil}, got[0].EarliestLocations)
				require.Len(t, got[0].Matches, 2)
				slices.Reverse(matches)
			}
		}
	}
}

func TestReportEarliestLegacyNestedCheckouts(t *testing.T) {
	outer := types.Occurrence{Kind: "git", Repository: "outer", AbsolutePath: "/src/tracked", Path: "tracked", Commit: "a", CommitDate: reportCommitDate}
	work := types.Occurrence{Kind: "git", Repository: ".", AbsolutePath: "/src/sub/x", Path: "x", WorkingTree: true}
	nested := work
	nested.AbsolutePath = "/src/sub/inner/x"
	s, findings, matches, rules := reportFixture(t, []types.Occurrence{outer}, []types.Occurrence{work}, []types.Occurrence{nested})
	for range 2 {
		var got []jsonFinding
		require.NoError(t, json.Unmarshal(renderJSON(t, s, findings, matches, rules), &got))
		first := got[0].EarliestLocations
		require.Len(t, first, 3)
		require.NotNil(t, first["/src"])
		require.Contains(t, first, "/src/sub")
		require.Contains(t, first, "/src/sub/inner")
		slices.Reverse(matches)
	}
}
