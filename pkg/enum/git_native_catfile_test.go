package enum

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

func TestCollectBlobEntriesFilterCompatibility(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake git is a POSIX shell script")
	}
	bin := t.TempDir()
	script := `#!/bin/sh
case " $* " in
  *" --filter=object:type=blob "*)
    echo "$TITUS_FILTER_ERROR" >&2
    exit 128 ;;
  *" --missing=print "*)
    if [ -n "$TITUS_WALK_ERROR" ]; then
      echo "$TITUS_WALK_ERROR" >&2
      exit 128
    fi ;;
  *) exit 2 ;;
esac
echo '1111111111111111111111111111111111111111 file.txt'
echo '?2222222222222222222222222222222222222222'
`
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	e := nativeEnum(t.TempDir())
	t.Setenv("TITUS_FILTER_ERROR", "fatal: invalid filter-spec 'object:type=blob'")
	rl, err := e.collectBlobEntries(t.Context())
	if err != nil || len(rl.blobs) != 1 || rl.blobs[0].path != "file.txt" || rl.missing != 1 {
		t.Fatalf("legacy fallback: blobs=%v missing=%d err=%v", rl.blobs, rl.missing, err)
	}
	t.Setenv("TITUS_WALK_ERROR", "fatal: bad object HEAD")
	if _, err := e.collectBlobEntries(t.Context()); err == nil || !strings.Contains(err.Error(), "bad object HEAD") {
		t.Fatalf("traversal failure was masked: %v", err)
	}
}

func fakeCatFile(t *testing.T, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake git is a POSIX shell script")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// M1: an early error in streamBlobContents returns promptly, even when git
// keeps writing to stdout and ignores the closed stdin.
func TestStreamBlobContents_EarlyErrorReturnsPromptly(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	id := strings.Repeat("a", 40)
	errStop := errors.New("stop")
	cases := []struct {
		name     string
		out      string
		callback error
		wantErr  func(error) bool
	}{
		{"malformed header", "garbage\\n", nil, func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "unexpected header")
		}},
		{"header for another id", strings.Repeat("b", 40) + " blob 5\\n", nil, func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "unexpected header")
		}},
		{"callback error", id + " blob 6\\nhello\\n", errStop, func(err error) bool {
			return errors.Is(err, errStop)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Flood stdout and ignore stdin: waiting without draining or
			// killing this process would hang.
			t.Setenv("TITUS_FAKE_CATFILE", tc.out)
			fakeCatFile(t, "#!/bin/sh\nprintf '%b' \"$TITUS_FAKE_CATFILE\"\nexec yes\n")
			rl, err := parseRevList(strings.NewReader(id + " path.env\n"))
			if err != nil || len(rl.blobs) != 1 {
				t.Fatalf("fixture: parseRevList = %d blobs, %v", len(rl.blobs), err)
			}
			// Force backpressure on stdin while the reader encounters an
			// error. Cancellation must release both pipes.
			rl.blobs = append(rl.blobs, make([]blobEntry, 8192)...)
			// Cancelled at cleanup so a hung run cannot leak the fake git.
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			e := nativeEnum(t.TempDir())
			e.config.MaxFileSize = 1024
			done := make(chan error, 1)
			go func() {
				done <- e.streamBlobContents(ctx, &rl, &blobIndex{}, repoIdentity{}, func([]byte, types.BlobID, types.Provenance) error {
					return tc.callback
				})
			}()
			select {
			case err := <-done:
				if !tc.wantErr(err) {
					t.Errorf("err = %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("streamBlobContents did not return within 10s after an early error: git was not stopped or drained")
			}
		})
	}
}

func TestStreamBlobContents_SecondReaderExit(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	// Both readers answer every request. Only the reader whose first
	// request starts with b fails, and only Wait can observe that error.
	fakeCatFile(t, `#!/bin/sh
status=0
while read -r id; do
  case "$id" in b*) status=7 ;; esac
  printf '%s missing\n' "$id"
done
exit "$status"
`)
	rl, err := parseRevList(strings.NewReader(strings.Repeat("a", 40) + " first\n" + strings.Repeat("b", 40) + " second\n"))
	if err != nil {
		t.Fatal(err)
	}
	rl.blobs = append(rl.blobs, make([]blobEntry, 8192)...)
	e := NewGitEnumerator(Config{Root: t.TempDir(), MaxFileSize: 1024})
	err = e.streamBlobContents(t.Context(), &rl, &blobIndex{}, repoIdentity{}, func([]byte, types.BlobID, types.Provenance) error {
		t.Fatal("unexpected callback for missing blob")
		return nil
	})
	if rl.missing != len(rl.blobs) || err == nil || !strings.Contains(err.Error(), "exit status 7") {
		t.Fatalf("got %d missing, err %v; want %d missing and exit status 7", rl.missing, err, len(rl.blobs))
	}
}

func TestCatFileReaders(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	for _, tc := range []struct {
		objects, readers int
		fileSize         int64
		want             int
	}{
		{8191, 0, 1024, 1},
		{8192, 0, 1024, 2},
		{16384, 1, 1024, 1},
		{16384, 0, 0, 1},
		{16384, 0, 64 << 20, 1},
		{16384, 0, 32 << 20, 2},
		{16384, 0, 16 << 20, 4},
	} {
		e := NewGitEnumerator(Config{NumReaders: tc.readers, MaxFileSize: tc.fileSize})
		if got := e.catFileReaders(tc.objects); got != tc.want {
			t.Errorf("%d objects, %d readers, max file size %d: got %d readers, want %d", tc.objects, tc.readers, tc.fileSize, got, tc.want)
		}
	}
}

// Mix skipped and decoded responses in the middle of each stream. A
// misplaced response also changes the primary working-tree path when
// distinct Git objects have the same decoded content.
func TestStreamBlobContents_OrderedReaders(t *testing.T) {
	skipIfNoGit(t)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			initGitRepoFormat(t, dir, format)
			plain := hashBlob(t, dir, "same")
			ids := []string{
				hashBlob(t, dir, string(encodeUTF16(t, "same", false, true))),
				plain,
				hashBlob(t, dir, "binary\x00data"),
				strings.Repeat("1", len(plain)),           // absent
				hashBlob(t, dir, strings.Repeat("x", 65)), // over limit
				hashBlob(t, dir, ""),
				hashBlob(t, dir, "last"),
			}
			const count = 16387 // uneven final stripe; more than a pipe of IDs
			var rl revList
			type expectedBlob struct{ path, text string }
			var want []expectedBlob
			missing := 0
			for i := range count {
				k := i % len(ids)
				path := strconv.Itoa(i)
				b, tail, ok := parseRevListLine([]byte(ids[k]+" "+path), len(plain), false)
				if !ok {
					t.Fatal("invalid fixture object")
				}
				rl.blobs = append(rl.blobs, b)
				if format == "sha256" {
					rl.tails = append(rl.tails, tail)
				}
				switch k {
				case 0, 1:
					want = append(want, expectedBlob{path, "same"})
				case 5:
					want = append(want, expectedBlob{path, ""})
				case 6:
					want = append(want, expectedBlob{path, "last"})
				case 3:
					missing++
				}
			}
			e := NewGitEnumerator(Config{Root: dir, MaxFileSize: 64})
			calls := 0
			err := e.streamBlobContents(t.Context(), &rl, &blobIndex{}, repoIdentity{}, func(content []byte, id types.BlobID, p types.Provenance) error {
				got := expectedBlob{p.Path(), string(content)}
				if calls >= len(want) || got != want[calls] || id != types.ComputeBlobID(content) {
					t.Fatalf("unexpected callback %d: %+v with ID %s", calls, got, id.Hex())
				}
				calls++
				return nil
			})
			if err != nil || calls != len(want) || rl.missing != missing {
				t.Fatalf("got %d callbacks, %d missing, err %v; want %d, %d", calls, rl.missing, err, len(want), missing)
			}
		})
	}
}

// Read more requests than fit in either pipe, in both supported object formats.
// Verify the whole stream, not just its length: reordered hashes misattribute blobs.
func TestCatFileRequestsAcrossBatches(t *testing.T) {
	for _, width := range []int{40, 64} {
		var input, want strings.Builder
		for i := range 4096 {
			suffix := strconv.FormatInt(int64(i), 16)
			id := strings.Repeat("0", width-len(suffix)) + suffix
			input.WriteString(id + " file.txt\n")
			want.WriteString(id + "\n")
		}
		rl, err := parseRevList(strings.NewReader(input.String()))
		if err != nil {
			t.Fatal(err)
		}
		var got strings.Builder
		if _, err := io.Copy(&got, &catFileRequests{rl: &rl, stride: 1}); err != nil {
			t.Fatal(err)
		}
		if got.String() != want.String() {
			t.Fatalf("%d-character object IDs changed across request batches", width)
		}
	}
}

// M2: a commit whose id and subject overflow the 32-bit arena is stored with
// empty strings. It must never read back another commit's bytes.
func TestParseBlobIndex_ArenaOverflowStoresEmpty(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("needs a 64-bit address space")
	}
	if testing.Short() {
		t.Skip("reserves a 4 GiB arena (untouched pages)")
	}
	c1 := strings.Repeat("1", 40)
	c2 := strings.Repeat("2", 40)
	b1 := strings.Repeat("a", 40)
	b2 := strings.Repeat("b", 40)

	p := &indexParser{
		z:       newNulReader(strings.NewReader(header(c1, "LEAKED-SUBJECT")+raw("100644", b1, "A", "one.txt")), nulReaderBuffer, maxRecord),
		pathIDs: make(map[string]uint32),
		nameIDs: make(map[string]uint32),
		cur:     -1,
	}
	if err := p.run(); err != nil {
		t.Fatal(err)
	}
	// Grow the arena to 10 bytes below the 32-bit limit, keeping c1's
	// bytes at offset 0. cap == len, so finish does not copy it.
	big := make([]byte, math.MaxUint32-10)
	copy(big, p.x.arena)
	p.x.arena = big

	p.z = newNulReader(strings.NewReader(header(c2, "SUBJECT-PAST-THE-LIMIT")+raw("100644", b2, "A", "two.txt")), nulReaderBuffer, maxRecord)
	if err := p.run(); err != nil {
		t.Fatal(err)
	}
	idx := p.finish()

	got := idx.lookup(mustHash(t, b2))
	if len(got) != 1 || got[0].Commit == nil {
		t.Fatalf("lookup(two.txt) = %+v, want one location with commit metadata", got)
	}
	m := got[0].Commit
	if m.CommitID != "" {
		t.Errorf("CommitID = %q, want empty (overflowed), never c1's id", m.CommitID)
	}
	if m.Message != "" {
		t.Errorf("Message = %q, want empty (overflowed), never another commit's bytes", m.Message)
	}
	if first := idx.lookup(mustHash(t, b1)); len(first) != 1 || first[0].Commit.CommitID != c1 || first[0].Commit.Message != "LEAKED-SUBJECT" {
		t.Errorf("lookup(one.txt) = %+v, want c1 intact", first)
	}
}
