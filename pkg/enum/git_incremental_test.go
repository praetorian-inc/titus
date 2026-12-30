package enum

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

type testGitCache struct {
	ids map[types.BlobID]bool
	err error
}

func (c *testGitCache) LoadGitBlobs(context.Context, string) error { return c.err }
func (c *testGitCache) HasGitBlob(id types.BlobID) bool            { return c.ids[id] }

// Cross request-buffer boundaries on every stripe. A metadata response has
// no body, even for an oversized or missing object; consuming one byte of the
// next header here would either lose a new blob or attribute it incorrectly.
func TestGitIncrementalMixedStream(t *testing.T) {
	skipIfNoGit(t)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	dir := t.TempDir()
	initGitRepoFormat(t, dir, "sha1")
	if err := hardenedGit(t.Context(), dir, "cat-file", "--batch-command", "--buffer").Run(); err != nil {
		t.Skip("Git does not support --batch-command")
	}
	plain := types.ComputeBlobID([]byte("same"))
	big := strings.Repeat("x", 65)
	missing := types.ComputeBlobID([]byte("missing"))
	ids := []string{
		hashBlob(t, dir, "same"), hashBlob(t, dir, "new"), missing.Hex(),
		hashBlob(t, dir, string(encodeUTF16(t, "same", false, true))),
		hashBlob(t, dir, big), hashBlob(t, dir, "binary\x00data"), hashBlob(t, dir, ""),
	}
	cache := &testGitCache{ids: map[types.BlobID]bool{plain: true, missing: true, types.ComputeBlobID([]byte(big)): true}}
	const cycles = 2341 // 16,387 objects; four uneven stripes
	for _, readers := range []int{1, 4} {
		t.Run(strconv.Itoa(readers), func(t *testing.T) {
			e := NewGitEnumerator(Config{Root: dir, MaxFileSize: 64, NumReaders: readers, GitCache: cache})
			var rl revList
			for i := range cycles * len(ids) {
				entry, _, ok := parseRevListLine([]byte(ids[i%len(ids)]+" "+strconv.Itoa(i)), sha1HexLen, false)
				require.True(t, ok)
				rl.blobs = append(rl.blobs, entry)
			}
			var calls int
			err := e.streamBlobContents(t.Context(), &rl, &blobIndex{}, repoIdentity{}, func(content []byte, id types.BlobID, prov types.Provenance) error {
				cycle, slot := calls/4, calls%4
				index := cycle*len(ids) + [...]int{0, 1, 3, 6}[slot]
				want := [...]string{"same", "new", "same", ""}[slot]
				wrongBody := (content == nil) != (slot == 0) || (slot != 0 && string(content) != want)
				if wrongBody || prov.Path() != strconv.Itoa(index) || id != types.ComputeBlobID([]byte(want)) {
					t.Fatalf("callback %d: got path %s, id %s, content %q, nil %t", calls, prov.Path(), id, content, content == nil)
				}
				calls++
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, 4*cycles, calls)
			require.Equal(t, cycles, rl.missing)
		})
	}
}

func TestGitIncrementalFallbacks(t *testing.T) {
	skipIfNoGit(t)
	const text = "keep reading this blob"
	id := types.ComputeBlobID([]byte(text))
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			initGitRepoFormat(t, dir, format)
			writeFile(t, filepath.Join(dir, "file"), text)
			gitAddCommit(t, dir, "initial")
			if format == "sha1" {
				git, err := exec.LookPath("git")
				require.NoError(t, err)
				t.Setenv("TITUS_REAL_GIT", git)
				fakeCatFile(t, `#!/bin/sh
case " $* " in *" --batch-command "*) exit 129 ;; esac
exec "$TITUS_REAL_GIT" "$@"
`)
			}
			e := nativeEnum(dir)
			cache := &testGitCache{ids: map[types.BlobID]bool{id: true}}
			if format == "sha256" {
				// A 20-byte index key is not a stored SHA-1 object ID.
				rl, err := e.collectBlobEntries(t.Context())
				require.NoError(t, err)
				for _, b := range rl.blobs {
					cache.ids[types.BlobID(b.hash)] = true
				}
			}
			e.config.GitCache = cache
			var bodies []string
			err := e.Enumerate(t.Context(), func(content []byte, got types.BlobID, _ types.Provenance) error {
				require.Equal(t, id, got)
				bodies = append(bodies, string(content))
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, []string{text}, bodies)
		})
	}
}

func TestGitIncrementalCacheFailure(t *testing.T) {
	skipIfNoGit(t)
	dir := t.TempDir()
	initGitRepo(t, dir)
	writeFile(t, filepath.Join(dir, "file"), "scan me")
	gitAddCommit(t, dir, "initial")
	e := nativeEnum(dir)
	failure := errors.New("cannot read prior scan")
	e.config.GitCache = &testGitCache{err: failure}
	err := e.Enumerate(t.Context(), func([]byte, types.BlobID, types.Provenance) error {
		t.Fatal("partial results returned after cache failure")
		return nil
	})
	require.ErrorIs(t, err, failure)
}
