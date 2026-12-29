//go:build !wasm

package matcher

import (
	"sync"

	"github.com/praetorian-inc/titus/pkg/types"
)

const (
	retryQueueCap = 500
	retryByteCap  = 256 << 20
)

func (s *Session) allowRetry(ruleID string, warnf func(string, ...any)) bool {
	s.mu.Lock()
	if s.timeouts == nil {
		s.timeouts = make(map[string]int)
	}
	s.timeouts[ruleID]++
	count := s.timeouts[ruleID]
	s.mu.Unlock()

	if count == retryBlacklistThreshold && warnf != nil {
		warnf("[warn] rule %s retries disabled after %d timeouts (likely catastrophic backtracking)\n",
			ruleID, retryBlacklistThreshold)
	}
	return count < retryBlacklistThreshold
}

// retryQueue owns timed-out inputs until the workers join and DrainTimedOut runs.
type retryQueue struct {
	retryMu      sync.Mutex
	retryJobs    []retryJob
	retryBlobs   map[types.BlobID][]int // indexes into retryJobs, bounded by retryQueueCap
	retryBytes   int
	retryDropped int
}

func (q *retryQueue) enqueue(j retryJob) {
	q.retryMu.Lock()
	// A blob may have multiple chunks, and multiple rules may time out
	// on one chunk. Share only within a chunk and enqueue each rule once.
	shared := false
	for _, idx := range q.retryBlobs[j.blobID] {
		prev := &q.retryJobs[idx]
		if prev.start != j.start {
			continue
		}
		if prev.rule.ID == j.rule.ID {
			q.retryMu.Unlock()
			return
		}
		j.content = prev.content
		shared = true
	}
	if len(q.retryJobs) >= retryQueueCap || (!shared && len(j.content) > retryByteCap-q.retryBytes) {
		q.retryDropped++
		q.retryMu.Unlock()
		return
	}
	src := j.content
	if !shared {
		// Even a capacity-limited subslice could otherwise pin the full file.
		j.content = make([]byte, len(src))
		q.retryBytes += len(src)
	}
	if q.retryBlobs == nil {
		q.retryBlobs = make(map[types.BlobID][]int)
	}
	q.retryBlobs[j.blobID] = append(q.retryBlobs[j.blobID], len(q.retryJobs))
	q.retryJobs = append(q.retryJobs, j)
	q.retryMu.Unlock()

	// Enqueuers only share the slice header. DrainTimedOut cannot read the
	// buffer until all matching workers (including this copy) have joined.
	if !shared {
		copy(j.content, src)
	}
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
	return jobs
}
