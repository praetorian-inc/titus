package main

import (
	"cmp"
	"time"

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

// A missing key means unseen. A present nil is final: even one incomparable
// occurrence makes the earliest introduction in this repository unknown.
func recordIntroduction(byRepo map[string]*jsonIntroduction, o types.Occurrence, truncated bool, start types.SourcePoint, match int) {
	repo := o.Repository
	if o.Host == "" && o.AbsolutePath != "" {
		repo = cmp.Or(absoluteFolder(o), repo)
	}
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
