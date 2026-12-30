package enum

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/praetorian-inc/titus/pkg/repoid"
	"github.com/praetorian-inc/titus/pkg/types"
)

// blobEntry holds a deduplicated blob and its first-seen rev-list path. hash
// is the blob's index key (see objectKey): the object id in a SHA-1
// repository, the first 20 bytes of it in a SHA-256 one.
type blobEntry struct {
	hash [20]byte
	path string
}

// repoIdentity is the repository identity stamped on every provenance record.
type repoIdentity struct {
	path   string // normalized remote identity, or the typed root
	host   string // resolver host of the origin remote; "" when there is no normalizable origin
	root   string // absolute scan root
	top    string // absolute repository top level when root is below it; "" when root is the top level
	remote bool   // path is a normalized remote identity
}

// gitBinaryAvailable returns true if the git binary is on PATH.
func gitBinaryAvailable() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

// enumerateAllHistoryNative uses native git commands for fast history enumeration.
//
// Phase 1 runs four tasks concurrently:
//   - git rev-list --all --objects: the scan set (the authority on which blobs
//     are scanned). Its failure fails the enumeration and cancels the others.
//   - git log with raw diff output: the blob index, which gives each blob
//     every path it had with the earliest commit for each path. Best effort:
//     a failure falls back to the rev-list path with no commit, and never
//     drops a blob.
//   - git config remote.origin.url: the repository identity. Best effort.
//   - taggedTreeBlobs: the blobs under trees that refs point at directly,
//     which are marked as possibly missing locations. Its failure fails the
//     enumeration, as rev-list's does.
//
// Incremental scans load the repository's cached text IDs alongside the index.
// Phase 2 streams blob content or metadata through ordered cat-file readers
// and invokes the callback once per text blob in rev-list order.
func (e *GitEnumerator) enumerateAllHistoryNative(ctx context.Context, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	root := e.config.Root
	var (
		rl         revList
		idx        *blobIndex
		indexErr   error
		remoteHost string
		remoteID   string
		remoteOK   bool
		// top is the repository's top level when root is below it.
		top string
		// treeBlobs are the blobs under trees that refs point at directly;
		// treeRefs counts those refs.
		treeBlobs map[[20]byte]struct{}
		treeRefs  int
		// lostHeads counts linked worktrees whose HEAD git could not
		// read (R5-3).
		lostHeads int
	)

	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		var err error
		rl, err = e.collectBlobEntries(gctx)
		return err
	})
	g.Go(func() error {
		idx, indexErr = e.indexBuilder()(gctx, root)
		return nil
	})
	g.Go(func() error {
		remoteHost, remoteID, remoteOK = originIdentity(gctx, root)
		top = repoTop(gctx, root)
		if cache := e.config.GitCache; cache != nil {
			return cache.LoadGitBlobs(gctx, e.repoIdentity(remoteHost, remoteID, remoteOK).path)
		}
		return nil
	})
	g.Go(func() error {
		var err error
		treeBlobs, treeRefs, lostHeads, err = taggedTreeBlobs(gctx, root)
		return err
	})
	if err := g.Wait(); err != nil {
		return err
	}

	warn := e.warnWriter()
	if indexErr != nil {
		// Each blob falls back to its one rev-list path, marked as possibly
		// missing others (R1).
		idx = unavailableIndex()
		if ctx.Err() == nil {
			_, _ = fmt.Fprintf(warn, "titus: git history index unavailable: %s; each blob falls back to one path and is marked as possibly missing locations\n", types.SanitizeDisplay(indexErr.Error())) // R6-3
		}
	}
	idx.setTaggedTrees(treeBlobs, treeRefs)
	idx.stats.lostWorktreeHeads = lostHeads
	idx.stats.malformed += rl.malformed
	writeEnumWarnings(warn, idx, rl.overlong)

	id := e.repoIdentity(remoteHost, remoteID, remoteOK)
	id.top = top
	err := e.streamBlobContents(ctx, &rl, idx, id, callback)
	writeMissingWarning(warn, rl.missing)
	return err
}

// writeMissingWarning reports objects the repository lacks, which were
// therefore not scanned. Titus never fetches them: a lazy fetch runs the
// scanned repository's own remote configuration (V1).
func writeMissingWarning(w io.Writer, missing int) {
	if missing > 0 {
		_, _ = fmt.Fprintf(w, "titus: %d git objects are missing from the repository (for example, not fetched by a partial clone) and were not scanned; fetch the full history to scan them\n", missing)
	}
}

// indexBuilder returns the blob index builder; tests inject their own.
func (e *GitEnumerator) indexBuilder() func(context.Context, string) (*blobIndex, error) {
	if e.buildIndex != nil {
		return e.buildIndex
	}
	return buildBlobIndex
}

// warnWriter returns where enumeration warnings go (stderr by default).
func (e *GitEnumerator) warnWriter() io.Writer {
	if e.warn != nil {
		return e.warn
	}
	return os.Stderr
}

// repoIdentity resolves the identity for the scanned root: the normalized
// origin remote and its resolver host when there is one, otherwise the root as
// the user typed it with no host.
func (e *GitEnumerator) repoIdentity(remoteHost, remoteID string, remoteOK bool) repoIdentity {
	root := e.config.Root
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	if remoteOK {
		return repoIdentity{path: remoteID, host: remoteHost, root: abs, remote: true}
	}
	return repoIdentity{path: typedRepoIdentity(root), root: abs}
}

// typedRepoIdentity is the display-safe form of a root with no remote: the
// value as typed, with URL credentials removed and control characters
// escaped. No host is guessed (SEC-3).
func typedRepoIdentity(root string) string {
	return types.SanitizeDisplay(repoid.RedactUserinfo(root))
}

// RemoteURL returns the URL of the origin remote of the repository at dir,
// read by git with the hardened configuration and environment (S3).
func RemoteURL(ctx context.Context, dir string) (string, error) {
	out, err := hardenedGit(ctx, dir, "config", "--get", "remote.origin.url").Output()
	if err != nil {
		return "", fmt.Errorf("git remote: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// originIdentity returns the resolver host and normalized identity of the
// origin remote.
func originIdentity(ctx context.Context, dir string) (host, id string, ok bool) {
	u, err := RemoteURL(ctx, dir)
	if err != nil {
		return "", "", false
	}
	return repoid.NormalizeHost(u)
}

// writeEnumWarnings prints the index warnings, folding rev-list's over-long
// records into the index's count so the user sees one over-long line. It
// runs once, after the index is built, so updating its stats is safe.
func writeEnumWarnings(w io.Writer, idx *blobIndex, revOverlong int) {
	if idx == nil {
		if revOverlong > 0 {
			_, _ = fmt.Fprintf(w, "titus: skipped %d over-long git records\n", revOverlong)
		}
		return
	}
	idx.stats.overlong += revOverlong
	idx.writeWarnings(w)
}

// collectBlobEntries runs git rev-list --all --objects and returns its
// deduplicated blob entries and record counts.
func (e *GitEnumerator) collectBlobEntries(ctx context.Context) (revList, error) {
	// A blob-only walk avoids streaming tree bodies through cat-file. It
	// must fail on missing objects: combining the filter with missing=print
	// silently hides missing subtrees (including those under tree tags).
	rl, err := runRevList(ctx, e.config.Root, nil, "rev-list", "--all", "--objects", "--filter=object:type=blob", "--missing=error")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !exit.Exited() || ctx.Err() != nil {
		return rl, err
	}
	// For incomplete repositories and Git versions without object:type,
	// discard the partial result and use the original authoritative walk.
	// Both commands run with lazy fetching disabled.
	return runRevList(ctx, e.config.Root, nil, "rev-list", "--all", "--objects", "--missing=print")
}

// runRevList runs git with args in dir, feeding it stdin when that is not
// nil, and parses its rev-list --objects output.
func runRevList(ctx context.Context, dir string, stdin io.Reader, args ...string) (revList, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := hardenedGit(ctx, dir, args...)
	cmd.Stdin = stdin
	stderr := &limitedBuffer{limit: 4 << 10}
	cmd.Stderr = stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return revList{}, fmt.Errorf("git rev-list: pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return revList{}, fmt.Errorf("git rev-list: start: %w", err)
	}

	rl, readErr := parseRevList(stdout)
	if readErr != nil {
		// SEC-10: stop git, drain the pipe, then reap.
		cancel()
		_, _ = io.Copy(io.Discard, stdout)
		_ = cmd.Wait()
		return revList{}, fmt.Errorf("git rev-list: read: %w", readErr)
	}

	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return revList{}, ctx.Err()
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return revList{}, fmt.Errorf("git rev-list: %w: %s", err, msg)
		}
		return revList{}, fmt.Errorf("git rev-list: %w", err)
	}
	return rl, nil
}

// revList is the parsed output of git rev-list --objects.
type revList struct {
	blobs []blobEntry
	// infoOnly parallels blobs when --batch-command is available and
	// some SHA-1 IDs have stored text. Both ends of each pipe consult it.
	infoOnly []bool
	// tails holds bytes 20-31 of each SHA-256 object id, parallel to blobs,
	// so cat-file can be given the full id. It is nil in a SHA-1
	// repository, which therefore pays nothing for SHA-256 support.
	tails     [][12]byte
	overlong  int // paths over maxRecord: id kept, path dropped (SEC-9)
	malformed int // lines that are not "<id>" or "<id> <path>" (SEC-8)
	// missing counts objects git could not read: "?<id>" lines from
	// rev-list's missing=print mode (a partial clone's unfetched objects) and
	// cat-file "missing" answers. None of them is scanned (V1, V2).
	missing int
}

// sha256 reports whether the repository uses SHA-256 object ids.
func (rl *revList) sha256() bool { return rl.tails != nil }

func (rl *revList) cached(i int) bool {
	return rl.infoOnly != nil && rl.infoOnly[i]
}

// A decoded UTF-16 blob is stored under its UTF-8 ID, not its Git ID,
// so it still takes the content path. SHA-256 IDs never use the cache.
func (e *GitEnumerator) planGitReads(ctx context.Context, rl *revList) {
	cache := e.config.GitCache
	if cache == nil || rl.sha256() {
		return
	}
	for i, blob := range rl.blobs {
		if !cache.HasGitBlob(types.BlobID(blob.hash)) {
			continue
		}
		if rl.infoOnly == nil {
			// Probe with empty input. Older Git must use --batch for the
			// entire walk; never replay callbacks after a stream error.
			if hardenedGit(ctx, e.config.Root, "cat-file", "--batch-command", "--buffer").Run() != nil {
				return
			}
			rl.infoOnly = make([]bool, len(rl.blobs))
		}
		rl.infoOnly[i] = true
	}
}

// objectHex returns the full hex object id of blobs[i].
func (rl *revList) objectHex(dst []byte, i int) []byte {
	dst = hex.AppendEncode(dst, rl.blobs[i].hash[:])
	if rl.sha256() {
		dst = hex.AppendEncode(dst, rl.tails[i][:])
	}
	return dst
}

// parseRevList parses "git rev-list --objects" output. Lines "<id> <path>"
// are objects; lines "<id>" are commits and are skipped. The id width (40
// for SHA-1, 64 for SHA-256) is fixed by the first valid line; a line of the
// other width, or that is not lowercase hex, is skipped and counted as
// malformed. A path longer than maxRecord is dropped and counted as
// over-long, as the go-git walk drops it (SEC-9, R2); its id is kept, so the
// blob is still scanned. A line is buffered up to maxRevListLine, so memory
// per line stays bounded whatever the id width.
func parseRevList(r io.Reader) (revList, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	seen := revListSeen{
		sha1:   make(map[[20]byte]struct{}),
		sha256: make(map[[32]byte]struct{}),
	}
	var (
		rl      revList
		width   int
		long    []byte // a line that did not fit in the reader's buffer
		tooLong bool
	)
	for {
		chunk, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(long)+len(chunk) > maxRevListLine {
				tooLong = true
				if len(long) == 0 {
					long = append(long, chunk[:min(len(chunk), sha256HexLen+1)]...)
				}
				continue
			}
			long = append(long, chunk...)
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return revList{}, err
		}
		line := chunk
		if len(long) > 0 {
			// The line's last chunk is bounded too: without this check a
			// line up to one buffer over the bound kept its path (R2).
			if !tooLong && len(long)+len(bytes.TrimSuffix(chunk, []byte{'\n'})) > maxRevListLine {
				tooLong = true
			}
			if !tooLong {
				long = append(long, chunk...)
			}
			line = long
		}
		line = bytes.TrimSuffix(line, []byte{'\n'})
		if tooLong {
			rl.overlong++
		}
		if len(line) > 0 || err == nil {
			rl.add(line, tooLong, &width, seen)
		}
		long, tooLong = long[:0], false
		if err != nil { // io.EOF
			return rl, nil
		}
	}
}

// maxRevListLine bounds one buffered rev-list line: the widest id, a space
// and a path of maxRecord. A longer line's path is over maxRecord whatever
// the id width, so it is dropped without being buffered.
const maxRevListLine = sha256HexLen + 1 + maxRecord

// revListSeen deduplicates rev-list objects on their full id. SHA-256 ids
// are keyed on all 32 bytes, so two blobs that share the 20-byte index key
// are both scanned rather than one being dropped as a duplicate.
type revListSeen struct {
	sha1   map[[20]byte]struct{}
	sha256 map[[32]byte]struct{}
}

// firstSight records id and reports whether it had not been seen before.
func (s revListSeen) firstSight(key [20]byte, tail [12]byte, sha256 bool) bool {
	if !sha256 {
		if _, dup := s.sha1[key]; dup {
			return false
		}
		s.sha1[key] = struct{}{}
		return true
	}
	var full [32]byte
	copy(full[:20], key[:])
	copy(full[20:], tail[:])
	if _, dup := s.sha256[full]; dup {
		return false
	}
	s.sha256[full] = struct{}{}
	return true
}

// add records one rev-list line.
func (rl *revList) add(line []byte, dropPath bool, width *int, seen revListSeen) {
	if id, ok := bytes.CutPrefix(line, []byte{'?'}); ok {
		// A "?" line (missing=print mode): an object the repository lacks. Titus never
		// fetches it (that would run the repository's remote config), so
		// it is counted and reported instead of being scanned.
		n := revListIDWidth(id)
		switch {
		case n != 0 && n == len(id) && bytes.Count(id, []byte{'0'}) == n:
			// The null id: a ref file that is not an object id, which
			// for-each-ref and go-git skip as a broken ref. It names no
			// object, so nothing is missing.
		case n != 0 && n == len(id):
			rl.missing++
		default:
			rl.malformed++
		}
		return
	}
	n := revListIDWidth(line)
	switch {
	case n == 0 || (*width != 0 && n != *width):
		rl.malformed++
		return
	case *width == 0:
		*width = n
	}
	if len(line) == n { // a commit
		return
	}
	if !dropPath && len(line)-(n+1) > maxRecord {
		// A path over maxRecord within the buffer bound: the same predicate
		// as the go-git walk's, so both keep or drop the same paths (R2).
		rl.overlong++
		dropPath = true
	}
	b, tail, ok := parseRevListLine(line, n, dropPath)
	if !ok {
		rl.malformed++
		return
	}
	if !seen.firstSight(b.hash, tail, n == sha256HexLen) {
		return
	}
	rl.blobs = append(rl.blobs, b)
	if n == sha256HexLen {
		rl.tails = append(rl.tails, tail)
	}
}

// revListIDWidth returns the length of the lowercase hex object id that
// starts line and is followed by the end of the line or a space, or 0.
func revListIDWidth(line []byte) int {
	for _, n := range [...]int{sha256HexLen, sha1HexLen} {
		if len(line) >= n && (len(line) == n || line[n] == ' ') && isHex(line[:n]) {
			return n
		}
	}
	return 0
}

// parseRevListLine decodes "<id> <path>" where the id is n hex characters.
// When dropPath is set only the id is kept.
func parseRevListLine(line []byte, n int, dropPath bool) (blobEntry, [12]byte, bool) {
	var b blobEntry
	hash, tail, ok := objectKey(line[:n])
	if !ok {
		return blobEntry{}, tail, false
	}
	b.hash = hash
	if !dropPath {
		b.path = string(line[n+1:])
	}
	return b, tail, true
}

// catFileRequests streams object IDs to git independently of the response
// reader. os/exec owns the copy goroutine and joins it in Wait, including on
// cancellation. Pipe backpressure bounds read-ahead without buffering blobs.
type catFileRequests struct {
	rl           *revList
	next, stride int
}

func (r *catFileRequests) Read(p []byte) (int, error) {
	if r.next >= len(r.rl.blobs) {
		return 0, io.EOF
	}
	// Leave room for the widest request and an explicit batch flush.
	width := 65
	if r.rl.infoOnly != nil {
		width = len("contents ") + sha1HexLen + 1 + len("flush\n")
	}
	if len(p) < width {
		return 0, io.ErrShortBuffer
	}
	out := p[:0:len(p)]
	for r.next < len(r.rl.blobs) && cap(out)-len(out) >= width {
		if r.rl.infoOnly != nil {
			if r.rl.cached(r.next) {
				out = append(out, "info "...)
			} else {
				out = append(out, "contents "...)
			}
		}
		out = append(r.rl.objectHex(out, r.next), '\n')
		r.next += r.stride
	}
	if r.rl.infoOnly != nil {
		out = append(out, "flush\n"...)
	}
	return len(out), nil
}

// Give each process enough work to amortize startup and its private pack
// cache. Respect a smaller --readers setting and the process CPU budget.
func (e *GitEnumerator) catFileReaders(objects int) int {
	// Each reader can hold one not-yet-delivered blob. Never prefetch
	// unbounded files or budget more than 64 MiB for this stage.
	if e.config.MaxFileSize <= 0 {
		return 1
	}
	n := max(1, min(4, runtime.GOMAXPROCS(0), objects/4096, int((64<<20)/e.config.MaxFileSize)))
	if e.config.NumReaders > 0 {
		n = min(n, e.config.NumReaders)
	}
	return n
}

type catFileStream struct {
	cmd    *exec.Cmd
	reader *bufio.Reader
	ready  chan catFileResult
}

type catFileResult struct {
	content []byte // nil when skipped; a zero-length blob is non-nil
	cached  bool   // metadata only: still report the blob's current locations
	missing bool
	err     error
}

func readCatFile(r *bufio.Reader, want []byte, limit int64, infoOnly bool) catFileResult {
	header, err := r.ReadString('\n')
	if err != nil {
		return catFileResult{err: fmt.Errorf("git cat-file: read header: %w", err)}
	}
	kind, size, missing, err := parseCatFileHeader(header, want)
	if err != nil {
		return catFileResult{err: fmt.Errorf("git cat-file: %w", err)}
	}
	if missing {
		return catFileResult{missing: true}
	}
	if infoOnly {
		// An info response has no body or trailing delimiter to discard.
		return catFileResult{cached: kind == "blob" && (limit <= 0 || size <= limit)}
	}
	if kind != "blob" || (limit > 0 && size > limit) {
		if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
			return catFileResult{err: fmt.Errorf("git cat-file: discard %s: %w", kind, err)}
		}
		return catFileResult{}
	}
	content := make([]byte, size)
	if _, err := io.ReadFull(r, content); err != nil {
		return catFileResult{err: fmt.Errorf("git cat-file: read content: %w", err)}
	}
	if _, err := r.ReadByte(); err != nil {
		return catFileResult{err: fmt.Errorf("git cat-file: read trailing newline: %w", err)}
	}
	return catFileResult{content: content}
}

// Each reader owns a stdout pipe. Sending on an unbuffered channel limits
// it to one complete blob ahead of the consumer, regardless of blob size.
func (s catFileStream) prefetch(ctx context.Context, rl *revList, first, stride int, limit int64) {
	var req [64]byte
	for i := first; i < len(rl.blobs); i += stride {
		result := readCatFile(s.reader, rl.objectHex(req[:0], i), limit, rl.cached(i))
		select {
		case s.ready <- result:
		case <-ctx.Done():
			return
		}
		if result.err != nil {
			return
		}
	}
}

// streamBlobContents feeds hashes to git cat-file --batch and invokes the
// callback once per text blob, with every location the index knows for it.
// An object cat-file reports missing is counted in rl.missing (V2).
func (e *GitEnumerator) streamBlobContents(ctx context.Context, rl *revList, idx *blobIndex, id repoIdentity, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) (err error) {
	if len(rl.blobs) == 0 {
		return ctx.Err()
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Stripe requests across Git processes to overlap pack decompression.
	// Each process sees every nth request, in order.
	n := e.catFileReaders(len(rl.blobs))
	e.planGitReads(ctx, rl)
	args := []string{"cat-file", "--batch", "--buffer"}
	if rl.infoOnly != nil {
		args[1] = "--batch-command"
	}
	if n > 1 {
		// Divide Git's default 96 MiB delta-base cache across the readers
		// rather than multiplying it by the number of processes.
		args = append([]string{"-c", fmt.Sprintf("core.deltaBaseCacheLimit=%dm", 96/n)}, args...)
	}
	streams := make([]catFileStream, 0, n)
	var readers sync.WaitGroup
	finished := false
	defer func() {
		if !finished {
			cancel()
		}
		readers.Wait()
		for _, s := range streams {
			if !finished {
				_, _ = io.Copy(io.Discard, s.reader)
			}
			if waitErr := s.cmd.Wait(); waitErr != nil && err == nil {
				err = fmt.Errorf("git cat-file: %w", waitErr)
				cancel()
			}
		}
		// Git can exit before the final callback cancels the scan.
		if parent.Err() != nil {
			err = parent.Err()
		}
	}()
	for i := range n {
		cmd := hardenedGit(ctx, e.config.Root, args...)
		cmd.Stdin = &catFileRequests{rl: rl, next: i, stride: n}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return fmt.Errorf("git cat-file: stdout pipe: %w", err)
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("git cat-file: start: %w", err)
		}
		s := catFileStream{cmd: cmd, reader: bufio.NewReaderSize(stdout, 256<<10)}
		if n > 1 {
			s.ready = make(chan catFileResult)
			readers.Go(func() { s.prefetch(ctx, rl, i, n, e.config.MaxFileSize) })
		}
		streams = append(streams, s)
	}

	// The first callback for a decoded BlobID owns its working-tree paths.
	// Keep rev-list order even for UTF-16 twins and verify each full ID.
	var req [64]byte
	for i, blob := range rl.blobs {
		if err := parent.Err(); err != nil {
			return err
		}
		var result catFileResult
		if n == 1 {
			result = readCatFile(streams[0].reader, rl.objectHex(req[:0], i), e.config.MaxFileSize, rl.cached(i))
		} else {
			select {
			case result = <-streams[i%n].ready:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if result.err != nil {
			return result.err
		}
		if result.missing {
			rl.missing++
			continue
		}
		if result.cached {
			if err := callback(nil, types.BlobID(blob.hash), blobProvenance(blob, idx, id)); err != nil {
				return err
			}
			continue
		}
		if result.content == nil {
			continue
		}
		text, isText, transcoded := decodeText(result.content)
		if !isText {
			continue
		}

		// In a SHA-1 repository the git blob id IS the BlobID of untranscoded
		// text: both are SHA-1("blob {len}\0{content}"). The index is keyed
		// by the git id either way.
		blobID := textBlobID(types.BlobID(blob.hash), text, transcoded, rl.sha256())
		if err := callback(text, blobID, blobProvenance(blob, idx, id)); err != nil {
			return err
		}
	}
	finished = true
	return nil
}

// parseCatFileHeader parses a git cat-file --batch header, "<id> <type>
// <size>" or "<id> missing", for the request id want. A header for another
// id, or one that does not fit the grammar, is an error: the stream can no
// longer be framed, so nothing after it can be trusted.
func parseCatFileHeader(line string, want []byte) (objType string, size int64, missing bool, err error) {
	line = strings.TrimSuffix(line, "\n")
	id, rest, _ := strings.Cut(line, " ")
	if id != string(want) { // want is always a well-formed id (objectHex)
		return "", 0, false, fmt.Errorf("unexpected header %q for %s", line, want)
	}
	if rest == "missing" {
		return "", 0, true, nil
	}
	objType, sizeStr, ok := strings.Cut(rest, " ")
	if !ok {
		return "", 0, false, fmt.Errorf("malformed header %q", line)
	}
	size, err = strconv.ParseInt(sizeStr, 10, 64)
	if err != nil {
		return "", 0, false, fmt.Errorf("parse size %q: %w", sizeStr, err)
	}
	if size < 0 {
		return "", 0, false, fmt.Errorf("negative size in header %q", line)
	}
	return objType, size, false, nil
}

// blobProvenance builds the provenance for one blob. Locations is every
// (path, earliest commit) the index recorded, sorted by path; the first is
// the primary location. The walk's own path, which is a path inside a tree a
// ref points at when the index lacks it, is added after them with no commit,
// so no path the walk reached is dropped. A blob the index does not know
// keeps that path alone. LocationsTruncated is set when the index dropped a
// location of this blob at its size limit (R1), whether or not it kept any,
// and for a blob under a tree a ref points at directly. It is also set when
// the walk's path is ambiguous against an index that may be incomplete (see
// matchLocationPath), so no location is collapsed away silently.
func blobProvenance(blob blobEntry, idx *blobIndex, id repoIdentity) types.GitProvenance {
	locs := idx.lookup(blob.hash)
	truncated := idx.locationsTruncated(blob.hash)
	if blob.path != "" {
		switch matchLocationPath(locs, blob.path) {
		case pathAbsent:
			locs = append(locs, types.GitLocation{Path: blob.path})
		case pathCutOnly:
			// The walk's path is either the cut of an indexed path or a
			// distinct path the index lost. A complete index holds the
			// walk's full path, so only unattributed index drops leave the
			// second reading open.
			truncated = truncated || idx.dropsUnattributed()
		}
	}
	if len(locs) == 0 {
		locs = []types.GitLocation{{Path: blob.path}}
	}
	return types.GitProvenance{
		RepoPath:           id.path,
		Host:               id.host,
		Commit:             locs[0].Commit,
		BlobPath:           locs[0].Path,
		RepoRoot:           id.root,
		RepoTop:            id.top,
		RemoteIdentity:     id.remote,
		Locations:          locs,
		LocationsTruncated: truncated,
	}
}

// locationMatch is how a walk path relates to a blob's indexed locations.
type locationMatch int

const (
	pathAbsent  locationMatch = iota // no indexed location can be this path
	pathExact                        // an indexed location is exactly this path
	pathCutOnly                      // only indexed paths holding a newline start with it
)

// matchLocationPath compares path, as the walk reported it, with locs, whose
// paths are whole (the index reads git log -z). rev-list prints a path only
// up to its first newline, so a path with no newline that matches no location
// exactly may still be the cut of a location whose first line it is: that is
// pathCutOnly, where the cut and a distinct path equal to it cannot be told
// apart from the walk alone. A path holding a newline was never cut.
func matchLocationPath(locs []types.GitLocation, path string) locationMatch {
	match := pathAbsent
	for _, l := range locs {
		if l.Path == path {
			return pathExact
		}
		if strings.Contains(path, "\n") {
			continue
		}
		if first, _, cut := strings.Cut(l.Path, "\n"); cut && first == path {
			match = pathCutOnly
		}
	}
	return match
}
