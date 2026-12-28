package matcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestPEMFixtureFiltering(t *testing.T) {
	// Use deterministic, non-key data instead of checking private material in.
	payload := make([]byte, 256)
	for i := range payload {
		payload[i] = byte(i)
	}
	encode := func() []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: payload})
	}
	fixture := encode()
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	payload[0]++
	other := encode()
	for _, id := range []string{"np.pem.1", "kingfisher.privkey.2"} {
		t.Run(id, func(t *testing.T) {
			r := loadBuiltinRule(t, id)
			require.NotNil(t, r.PatternRequirements)
			require.NotEmpty(t, r.PatternRequirements.IgnorePEMSHA256)
			r.PatternRequirements.IgnorePEMSHA256 = digest
			m, err := New(Config{Rules: []*types.Rule{r}})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			for _, sep := range []string{"\n", "\r\n", `\n`, "\n    ", "\\n\" +\n    \""} {
				variant := bytes.ReplaceAll(bytes.TrimSpace(fixture), []byte{'\n'}, []byte(sep))
				require.True(t, matchesPEMDigest(variant, strings.ToUpper(digest)))
				changed := bytes.ReplaceAll(bytes.TrimSpace(other), []byte{'\n'}, []byte(sep))
				require.False(t, matchesPEMDigest(changed, digest))
				if id == "np.pem.1" {
					retained, err := m.Match(changed)
					require.NoError(t, err)
					require.Len(t, retained, 1, "must still detect a different payload with separator %q", sep)
				}
				matches, err := m.Match(variant)
				require.NoError(t, err)
				require.Empty(t, matches)
			}
			matches, err := m.Match(bytes.Join([][]byte{fixture, other}, []byte{'\n'}))
			require.NoError(t, err)
			require.Len(t, matches, 1)
			require.Equal(t, bytes.TrimSpace(other), matches[0].Snippet.Matching)
		})
	}
	require.False(t, matchesPEMDigest(append(bytes.Clone(other), fixture...), digest))
	require.False(t, matchesPEMDigest(bytes.TrimSuffix(fixture, []byte("-----END PRIVATE KEY-----\n")), digest))
}
