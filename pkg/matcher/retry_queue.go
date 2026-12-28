//go:build !wasm

package matcher

import (
	"bytes"
	"sync"

	"github.com/praetorian-inc/titus/pkg/types"
)

const (
	retryQueueCap = 500
	retryByteCap  = 256 << 20
)

// retryQueue owns timed-out inputs until the workers join and DrainTimedOut runs.
type retryQueue struct {
	retryMu      sync.Mutex
	retryJobs    []retryJob
	retryBlobs   map[types.BlobID]struct{}
	retryBytes   int
	retryDropped int
}

func (q *retryQueue) enqueue(j retryJob) {
	q.retryMu.Lock()
	defer q.retryMu.Unlock()
	if len(q.retryJobs) >= retryQueueCap || len(j.content) > retryByteCap-q.retryBytes {
		q.retryDropped++
		return
	}
	// A chunk can pin an entire multi-GiB file even with a restricted slice
	// capacity. Own only the bytes charged to this job, never the caller's buffer.
	j.content = bytes.Clone(j.content)
	q.retryBytes += len(j.content)
	q.retryJobs = append(q.retryJobs, j)
	if q.retryBlobs == nil {
		q.retryBlobs = make(map[types.BlobID]struct{})
	}
	q.retryBlobs[j.blobID] = struct{}{}
}

// HasPendingRetry reports whether a blob still needs its provenance retained.
func (q *retryQueue) HasPendingRetry(blobID types.BlobID) bool {
	q.retryMu.Lock()
	defer q.retryMu.Unlock()
	_, ok := q.retryBlobs[blobID]
	return ok
}

func (q *retryQueue) take(warnf func(string, ...any)) []retryJob {
	q.retryMu.Lock()
	jobs, dropped := q.retryJobs, q.retryDropped
	q.retryJobs, q.retryBlobs = nil, nil
	q.retryBytes, q.retryDropped = 0, 0
	q.retryMu.Unlock()

	if dropped > 0 && warnf != nil {
		warnf("[warn] retry queue cap (%d jobs or %d MiB) reached; %d (blob, rule) pairs were not retried\n",
			retryQueueCap, retryByteCap>>20, dropped)
	}
	if len(jobs) < 2 {
		return jobs
	}
	// Retry each (blob, rule) once. Clear discarded references before replay.
	type pair struct {
		blob types.BlobID
		rule string
	}
	seen := make(map[pair]struct{}, len(jobs))
	unique := jobs[:0]
	for _, j := range jobs {
		k := pair{j.blobID, j.rule.ID}
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			unique = append(unique, j)
		}
	}
	clear(jobs[len(unique):])
	return unique
}
