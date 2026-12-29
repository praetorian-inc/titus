package scoring

import (
	"context"
	"fmt"
	"testing"

	"github.com/praetorian-inc/titus/pkg/atlas"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Credential extraction tests
// ---------------------------------------------------------------------------

func TestExtractAtlasDigestCredentials_BothPresent(t *testing.T) {
	m := &types.Match{
		NamedGroups: map[string][]byte{},
		Snippet: types.Snippet{
			Before:   []byte("ATLAS_PUBLIC_KEY=yhltsvan\nATLAS_PRIVATE_KEY="),
			Matching: []byte("2c130c23-e6b6-4da8-a93f-a8bf33218830"),
		},
	}
	pubKey, privKey, ok := atlas.ExtractDigestCredentials(m)
	assert.True(t, ok)
	assert.Equal(t, "yhltsvan", pubKey)
	assert.Equal(t, "2c130c23-e6b6-4da8-a93f-a8bf33218830", privKey)
}

func TestExtractAtlasDigestCredentials_MissingPubKey(t *testing.T) {
	m := &types.Match{
		Snippet: types.Snippet{
			Matching: []byte("privkey-uuid"),
		},
	}
	_, _, ok := atlas.ExtractDigestCredentials(m)
	assert.False(t, ok, "should return false when PUBKEY is missing")
}

func TestExtractAtlasServiceAccountCredentials_Present(t *testing.T) {
	m := &types.Match{
		Snippet: types.Snippet{
			After:    []byte("\nclient_id=mdb_sa_id_example"),
			Matching: []byte("mdb_sa_sk_BdIX_jLzut2WTgglKzKvSgWMDDj5hEoTqdwOyLOL"),
		},
	}
	id, token, ok := atlas.ExtractServiceAccountCredentials(m)
	assert.True(t, ok)
	assert.Equal(t, "mdb_sa_id_example", id)
	assert.Equal(t, "mdb_sa_sk_BdIX_jLzut2WTgglKzKvSgWMDDj5hEoTqdwOyLOL", token)
}

func TestExtractAtlasServiceAccountCredentials_Empty(t *testing.T) {
	m := &types.Match{
		Snippet: types.Snippet{
			Matching: []byte(""),
		},
	}
	_, _, ok := atlas.ExtractServiceAccountCredentials(m)
	assert.False(t, ok)
}

// ---------------------------------------------------------------------------
// IsDynamic tests
// ---------------------------------------------------------------------------

func TestAtlasOrgOwnerCondition_IsDynamic(t *testing.T) {
	cond := &atlasOrgOwnerCondition{}
	mod := Modifier{Condition: cond}
	assert.True(t, mod.IsDynamic())
}

func TestAtlasProjectReadOnlyCondition_IsDynamic(t *testing.T) {
	cond := &atlasProjectReadOnlyCondition{}
	mod := Modifier{Condition: cond}
	assert.True(t, mod.IsDynamic())
}

// ---------------------------------------------------------------------------
// Mock implementation
// ---------------------------------------------------------------------------

type mockAtlasAPI struct {
	orgs        []atlas.OrgMembership
	orgsErr     error
	projects    []atlas.ProjectMembership
	projectsErr error
}

func (m *mockAtlasAPI) ListOrgs(_ context.Context) ([]atlas.OrgMembership, error) {
	return m.orgs, m.orgsErr
}

func (m *mockAtlasAPI) ListProjects(_ context.Context) ([]atlas.ProjectMembership, error) {
	return m.projects, m.projectsErr
}

func fakeAtlasFactory(api atlas.API) atlas.ClientFactory {
	return func(_ context.Context, _ string, _ map[string]string) (atlas.API, error) {
		return api, nil
	}
}

func atlasDigestTestMatch() *types.Match {
	return &types.Match{
		RuleID:      "kingfisher.mongodb.1",
		NamedGroups: map[string][]byte{},
		Snippet: types.Snippet{
			Before:   []byte("ATLAS_PUBLIC_KEY=yhltsvan\nATLAS_PRIVATE_KEY="),
			Matching: []byte("2c130c23-e6b6-4da8-a93f-a8bf33218830"),
		},
	}
}

func atlasServiceAccountTestMatch() *types.Match {
	return &types.Match{
		RuleID: "kingfisher.mongodb.4",
		Snippet: types.Snippet{
			Before:   []byte("client_id=mdb_sa_id_example\n"),
			Matching: []byte("mdb_sa_sk_BdIX_jLzut2WTgglKzKvSgWMDDj5hEoTqdwOyLOL"),
		},
	}
}

// ---------------------------------------------------------------------------
// atlasOrgOwnerCondition tests
// ---------------------------------------------------------------------------

func TestAtlasOrgOwnerCondition_FiresWhenOrgOwner(t *testing.T) {
	cond := &atlasOrgOwnerCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			orgs: []atlas.OrgMembership{
				{OrgID: "org1", Roles: []string{"ORG_OWNER"}},
			},
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasDigestTestMatch())
	require.NoError(t, err)
	assert.True(t, fired)
}

func TestAtlasOrgOwnerCondition_DoesNotFireForMember(t *testing.T) {
	cond := &atlasOrgOwnerCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			orgs: []atlas.OrgMembership{
				{OrgID: "org1", Roles: []string{"ORG_MEMBER"}},
			},
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasDigestTestMatch())
	require.NoError(t, err)
	assert.False(t, fired)
}

// ---------------------------------------------------------------------------
// atlasProjectReadOnlyCondition tests
// ---------------------------------------------------------------------------

func TestAtlasProjectReadOnlyCondition_FiresWhenAllReadOnly(t *testing.T) {
	cond := &atlasProjectReadOnlyCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			projects: []atlas.ProjectMembership{
				{GroupID: "p1", Roles: []string{"GROUP_READ_ONLY"}},
				{GroupID: "p2", Roles: []string{"GROUP_DATA_ACCESS_READ_ONLY"}},
			},
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasDigestTestMatch())
	require.NoError(t, err)
	assert.True(t, fired)
}

func TestAtlasProjectReadOnlyCondition_DoesNotFireWhenOwner(t *testing.T) {
	cond := &atlasProjectReadOnlyCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			projects: []atlas.ProjectMembership{
				{GroupID: "p1", Roles: []string{"GROUP_OWNER"}},
			},
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasDigestTestMatch())
	require.NoError(t, err)
	assert.False(t, fired)
}

func TestAtlasProjectReadOnlyCondition_DoesNotFireWhenNoProjects(t *testing.T) {
	cond := &atlasProjectReadOnlyCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			projects: []atlas.ProjectMembership{},
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasDigestTestMatch())
	require.NoError(t, err)
	assert.False(t, fired)
}

func TestAtlasOrgOwnerCondition_FiresWithServiceAccountToken(t *testing.T) {
	cond := &atlasOrgOwnerCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			orgs: []atlas.OrgMembership{
				{OrgID: "org1", Roles: []string{"ORG_OWNER"}},
			},
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasServiceAccountTestMatch())
	require.NoError(t, err)
	assert.True(t, fired)
}

// ---------------------------------------------------------------------------
// Error handling tests
// ---------------------------------------------------------------------------

func TestAtlasOrgOwnerCondition_ReturnsFalseOnError(t *testing.T) {
	cond := &atlasOrgOwnerCondition{
		clientFactory: fakeAtlasFactory(&mockAtlasAPI{
			orgsErr: fmt.Errorf("unauthorized"),
		}),
	}
	fired, err := cond.Evaluate(context.Background(), atlasDigestTestMatch())
	assert.NoError(t, err)
	assert.False(t, fired)
}

// ---------------------------------------------------------------------------
// ClientFromMatch dispatch tests
// ---------------------------------------------------------------------------

func TestClientFromMatch_UnknownRuleID_ReturnsNil(t *testing.T) {
	m := &types.Match{
		RuleID: "unknown.rule.99",
	}
	client, err := atlas.ClientFromMatch(context.Background(), m, nil)
	require.NoError(t, err)
	assert.Nil(t, client)
}
