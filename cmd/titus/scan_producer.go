package main

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/praetorian-inc/titus/pkg/types"
)

// scanProducer handles both local scans (including merged working trees) and
// cloned repositories. Only a native Git walk can omit stored blob bodies.
type scanProducer struct {
	store   store.Store
	matcher matcher.Matcher
	cache   gitScanCache

	totalBytes, blobCount, skippedCount atomic.Int64
}

type gitScanCache struct {
	db    *store.SQLiteStore
	repo  string
	blobs map[types.BlobID]store.GitBlobState
}

func (p *scanProducer) gitCache() enum.GitBlobCache {
	db, ok := p.store.(*store.SQLiteStore)
	if !scanIncremental || !scanGit || !ok {
		return nil
	}
	p.cache.db = db
	return &p.cache
}

func (c *gitScanCache) LoadGitBlobs(ctx context.Context, repo string) error {
	blobs, err := c.db.GitBlobs(ctx, repo)
	if err != nil {
		return fmt.Errorf("loading incremental Git scan: %w", err)
	}
	c.repo, c.blobs = repo, blobs
	return nil
}

func (c *gitScanCache) HasGitBlob(id types.BlobID) bool {
	_, ok := c.blobs[id]
	return ok
}

func (p *scanProducer) incremental(job *blobJob) (bool, error) {
	state, hit := p.cache.blobs[job.blobID]
	if !hit {
		// This includes other repositories and blobs committed during this
		// scan, so the live store remains authoritative on snapshot misses.
		send, _, err := incrementalJob(p.store, p.matcher, job)
		return send, err
	}
	job.size = state.Size
	job.stored = true
	job.known = state.Matched || matcher.HasPendingRetry(p.matcher, job.blobID)
	// Only an unchanged, clean provenance upsert is a no-op. Matches must
	// always reach the worker for new paths, working copies and host data.
	gp, git := job.prov.(types.GitProvenance)
	if !git || job.known || gp.LocationsTruncated || gp.RepoPath != p.cache.repo || gp.BlobPath != state.Path {
		return true, nil
	}
	commit := ""
	if gp.Commit != nil {
		commit = gp.Commit.CommitID
	}
	return commit != state.Commit, nil
}

func (p *scanProducer) produce(ctx context.Context, e enum.Enumerator, jobs chan<- blobJob) error {
	defer close(jobs)
	return e.Enumerate(ctx, func(content []byte, id types.BlobID, prov types.Provenance) error {
		job := blobJob{content: content, size: int64(len(content)), blobID: id, prov: prov}
		send := true
		if scanIncremental {
			var err error
			send, err = p.incremental(&job)
			if err != nil {
				return err
			}
			if job.stored {
				p.skippedCount.Add(1)
			}
		}
		p.totalBytes.Add(job.size)
		if n := p.blobCount.Add(1); verbose && n%1000 == 0 {
			fmt.Fprintf(os.Stderr, "[enumerate] %d files discovered (%d bytes)\n", n, p.totalBytes.Load())
		}
		if !send {
			return nil
		}
		select {
		case jobs <- job:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}
