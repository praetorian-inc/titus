package scoring

import (
	"context"
	"testing"

	"github.com/praetorian-inc/titus/pkg/atlas"
	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/rule"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// atlasMatch builds a kingfisher.mongodb.1 match the way the MATCHER builds one.
//
// Snippet.Matching holds the whole matched span — the rule spans from the
// mongodb/atlas keyword through the private-key label to the UUID — while
// Groups[0] holds the captured UUID alone.
func atlasMatch(before, matched, after string) *types.Match {
	uuid := atlas.PrivateKeyPattern.FindString(matched)
	var groups [][]byte
	if uuid != "" {
		groups = [][]byte{[]byte(uuid)}
	}
	return &types.Match{
		RuleID:      "kingfisher.mongodb.1",
		NamedGroups: map[string][]byte{},
		Groups:      groups,
		Snippet: types.Snippet{
			Before:   []byte(before),
			Matching: []byte(matched),
			After:    []byte(after),
		},
	}
}

const (
	atlasPriv = "2c130c23-e6b6-4da8-a93f-a8bf33218830"
	atlasPub  = "yhltsvan"
)

func TestAtlasDigest_PairsPublicKeyFromContextBefore(t *testing.T) {
	m := atlasMatch("ATLAS_PUBLIC_KEY=yhltsvan\nATLAS_PRIVATE_KEY=", atlasPriv, "\n")
	pub, priv, ok := atlas.ExtractDigestCredentials(m)
	require.True(t, ok, "should pair the public key from preceding context")
	assert.Equal(t, atlasPub, pub)
	assert.Equal(t, atlasPriv, priv)
}

func TestAtlasDigest_PairsPublicKeyFromContextAfter(t *testing.T) {
	m := atlasMatch("atlas_private_key: ", atlasPriv, "\natlas_public_key: yhltsvan\n")
	pub, _, ok := atlas.ExtractDigestCredentials(m)
	require.True(t, ok)
	assert.Equal(t, atlasPub, pub)
}

func TestAtlasDigest_PairsFromCurlUserForm(t *testing.T) {
	m := atlasMatch(`curl --user "yhltsvan:`, atlasPriv, `" --digest -X GET https://cloud.mongodb.com/api/atlas/v2/groups`)
	pub, _, ok := atlas.ExtractDigestCredentials(m)
	require.True(t, ok)
	assert.Equal(t, atlasPub, pub)
}

func TestAtlasDigest_DoesNotPairUnrelatedWords(t *testing.T) {
	m := atlasMatch("// deployed absolute controls\nprivate_key = ", atlasPriv, "\n")
	_, _, ok := atlas.ExtractDigestCredentials(m)
	assert.False(t, ok, "an unanchored 8-letter word must not be taken for a public key")
}

func TestAtlasDigest_NoPublicKeyInContext(t *testing.T) {
	m := atlasMatch("ATLAS_PRIVATE_KEY=", atlasPriv, "\n")
	_, _, ok := atlas.ExtractDigestCredentials(m)
	assert.False(t, ok)
}

func TestBuiltinAtlasScorer_DigestModifierGetsCredentials(t *testing.T) {
	m := atlasMatch("ATLAS_PUBLIC_KEY=yhltsvan\nATLAS_PRIVATE_KEY=", atlasPriv, "\n")

	var gotAuth, gotPub, gotPriv string
	client, err := atlas.ClientFromMatch(context.Background(), m,
		func(_ context.Context, authType string, creds map[string]string) (atlas.API, error) {
			gotAuth, gotPub, gotPriv = authType, creds["publicKey"], creds["privateKey"]
			return stubAtlasAPI{}, nil
		})
	require.NoError(t, err)

	require.NotNil(t, client, "digest path must produce a client; nil means credentials were never assembled")
	assert.Equal(t, "digest", gotAuth)
	assert.Equal(t, atlasPub, gotPub)
	assert.Equal(t, atlasPriv, gotPriv)
}

type stubAtlasAPI struct{ atlas.API }

func TestAtlasDigest_PrivateKeyIsTheUUIDNotTheWholeSpan(t *testing.T) {
	m := atlasMatch("", "ATLAS_PUBLIC_KEY=yhltsvan\nATLAS_PRIVATE_KEY="+atlasPriv, "\n")
	pub, priv, ok := atlas.ExtractDigestCredentials(m)
	require.True(t, ok)
	assert.Equal(t, atlasPub, pub)
	assert.Equal(t, atlasPriv, priv, "must be the UUID alone, not the matched span")
	assert.NotContains(t, priv, "ATLAS_", "the label must not leak into the credential")
}

func TestAtlasDigest_MultiplePairs_PicksNearestPublicKey(t *testing.T) {
	const otherPub = "abcdefgh"
	before := "ATLAS_PUBLIC_KEY=" + otherPub + "\n" +
		"ATLAS_PRIVATE_KEY=11111111-2222-3333-4444-555555555555\n" +
		"ATLAS_PUBLIC_KEY=" + atlasPub + "\n"
	m := atlasMatch(before, "ATLAS_PRIVATE_KEY="+atlasPriv, "\n")

	pub, priv, ok := atlas.ExtractDigestCredentials(m)
	require.True(t, ok)
	assert.Equal(t, atlasPriv, priv)
	assert.Equal(t, atlasPub, pub, "must pair with the nearest preceding public key, not the first")
	assert.NotEqual(t, otherPub, pub)
}

func TestAtlasDigest_AgainstRealMatcherOutput(t *testing.T) {
	rules, err := rule.NewLoader().LoadBuiltinRules()
	require.NoError(t, err)
	var atlasRule *types.Rule
	for _, r := range rules {
		if r.ID == "kingfisher.mongodb.1" {
			atlasRule = r
		}
	}
	require.NotNil(t, atlasRule)

	mm, err := matcher.NewPortableRegexp([]*types.Rule{atlasRule}, 3, nil)
	require.NoError(t, err)

	input := "ATLAS_PUBLIC_KEY=" + atlasPub + "\nATLAS_PRIVATE_KEY=" + atlasPriv + "\n"
	matches, err := mm.Match([]byte(input))
	require.NoError(t, err)
	require.NotEmpty(t, matches, "the rule must detect a realistic Atlas key pair")

	pub, priv, ok := atlas.ExtractDigestCredentials(matches[0])
	require.True(t, ok, "digest credentials must be recoverable from a real match")
	assert.Equal(t, atlasPub, pub)
	assert.Equal(t, atlasPriv, priv)
}
