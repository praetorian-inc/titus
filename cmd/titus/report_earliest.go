package main

import (
	"cmp"
	"path"
	"path/filepath"
	"time"

	"github.com/praetorian-inc/titus/pkg/repoid"
	"github.com/praetorian-inc/titus/pkg/types"
)

type jsonIntroduction struct {
	Path       string    `json:"path"`
	Commit     string    `json:"commit"`
	CommitDate time.Time `json:"commit_date"`
	Line       int       `json:"line"`
	Column     int       `json:"column"`
	match      int       // owning match in this export, never a persisted identifier
}

// Repository identity is distinct from the base used to display a path.
// Before local roots were stored, only committed paths reliably identified
// the checkout. A direct blob tag has no path, just its absolute base.
func introductionRepository(o types.Occurrence) string {
	if o.LocalRepoRoot != "" {
		return o.LocalRepoRoot
	}
	if o.Host == "" && o.AbsolutePath != "" {
		if o.Path == "" {
			return filepath.ToSlash(o.AbsolutePath)
		}
		if folder := absoluteFolder(o); folder != "" {
			return folder
		}
	}
	return repoid.RedactUserinfo(o.Repository)
}

// Older working-tree rows only identify the scan directory. Look for the
// nearest recorded top with the same repository name, never consulting the
// filesystem or using another working-tree row as evidence of a checkout.
func resolveLegacyWorktrees(byRepo map[string]*jsonIntroduction, legacy []types.Occurrence, matches []*types.Match, cache map[types.BlobID]blobLocations) {
	type identity struct{ name, root string }
	roots := make(map[identity]bool)
	for _, m := range matches {
		for _, o := range cache[m.BlobID].occs {
			if o.Kind == "git" && !o.WorkingTree {
				roots[identity{repoid.RedactUserinfo(o.Repository), introductionRepository(o)}] = true
			}
		}
	}
	for _, o := range legacy {
		name := repoid.RedactUserinfo(o.Repository)
		folder := introductionRepository(o)
		repo := folder
		if roots[identity{name, name}] {
			repo = name // remote recorded before the host column existed
		}
		for dir := folder; ; {
			if roots[identity{name, dir}] {
				repo = dir
				break
			}
			parent := path.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		byRepo[repo] = nil
	}
}

// A missing key means unseen. A present nil is final: even one incomparable
// occurrence makes the earliest introduction in this repository unknown.
func recordIntroduction(byRepo map[string]*jsonIntroduction, repo string, o types.Occurrence, truncated bool, start types.SourcePoint, match int) {
	if truncated || o.WorkingTree || o.Commit == "" || o.CommitDate.IsZero() || o.Path == "" {
		byRepo[repo] = nil
		return
	}
	first, seen := byRepo[repo]
	if seen {
		if first == nil || cmp.Or(
			o.CommitDate.Compare(first.CommitDate),
			cmp.Compare(o.Path, first.Path),
			cmp.Compare(o.Commit, first.Commit),
			cmp.Compare(start.Line, first.Line),
			cmp.Compare(start.Column, first.Column),
		) >= 0 {
			return
		}
	} else {
		first = new(jsonIntroduction)
		byRepo[repo] = first
	}
	*first = jsonIntroduction{
		Path: o.Path, Commit: o.Commit, CommitDate: o.CommitDate.UTC(),
		Line: start.Line, Column: start.Column, match: match,
	}
}
