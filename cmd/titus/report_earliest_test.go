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
	byRepo := make(map[string]*jsonIntroduction)
	for _, dir := range []string{"one", "two"} {
		o := types.Occurrence{Kind: "git", Repository: ".", Path: "f", AbsolutePath: filepath.Join(dir, "f"), Commit: "a", CommitDate: reportCommitDate}
		recordIntroduction(byRepo, o, dir == "two", types.SourcePoint{Line: 5}, 0)
	}
	require.Len(t, byRepo, 2)
	require.NotNil(t, byRepo["one"])
	require.Nil(t, byRepo["two"])
}
