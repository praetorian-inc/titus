package validator

import (
	"context"
	"fmt"
	"testing"

	"github.com/praetorian-inc/titus/pkg/atlas"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockAtlasClient struct {
	projects    []atlas.ProjectMembership
	projectsErr error
}

func (m *mockAtlasClient) ListOrgs(_ context.Context) ([]atlas.OrgMembership, error) {
	return nil, nil
}

func (m *mockAtlasClient) ListProjects(_ context.Context) ([]atlas.ProjectMembership, error) {
	return m.projects, m.projectsErr
}

func atlasFactory(api atlas.API) atlas.ClientFactory {
	return func(_ context.Context, _ string, _ map[string]string) (atlas.API, error) {
		return api, nil
	}
}

func atlasDigestMatch() *types.Match {
	return &types.Match{
		RuleID:      "kingfisher.mongodb.1",
		NamedGroups: map[string][]byte{},
		Groups:      [][]byte{[]byte("2c130c23-e6b6-4da8-a93f-a8bf33218830")},
		Snippet: types.Snippet{
			Before:   []byte("ATLAS_PUBLIC_KEY=yhltsvan\nATLAS_PRIVATE_KEY="),
			Matching: []byte("2c130c23-e6b6-4da8-a93f-a8bf33218830"),
		},
	}
}

func atlasBearerMatch() *types.Match {
	return &types.Match{
		RuleID: "kingfisher.mongodb.4",
		Snippet: types.Snippet{
			Matching: []byte("mdb_sa_sk_BdIX_jLzut2WTgglKzKvSgWMDDj5hEoTqdwOyLOL"),
		},
	}
}

func TestAtlasValidator_Identity(t *testing.T) {
	v := NewAtlasValidator()
	assert.Equal(t, "atlas", v.Name())
	assert.True(t, v.CanValidate("kingfisher.mongodb.1"))
	assert.True(t, v.CanValidate("kingfisher.mongodb.4"))
	assert.False(t, v.CanValidate("kingfisher.mongodb.2"))
	assert.False(t, v.CanValidate("kingfisher.mongodb.3"))
	assert.False(t, v.CanValidate("np.mongodb.1"))
}

func TestAtlasValidator_ValidDigestCredentials(t *testing.T) {
	v := NewAtlasValidatorWithFactory(atlasFactory(&mockAtlasClient{
		projects: []atlas.ProjectMembership{{GroupID: "p1", Name: "test"}},
	}))
	result, err := v.Validate(context.Background(), atlasDigestMatch())
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
	assert.Contains(t, result.Message, "valid")
}

func TestAtlasValidator_ValidBearerToken(t *testing.T) {
	v := NewAtlasValidatorWithFactory(atlasFactory(&mockAtlasClient{
		projects: []atlas.ProjectMembership{},
	}))
	result, err := v.Validate(context.Background(), atlasBearerMatch())
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestAtlasValidator_InvalidCredentials(t *testing.T) {
	v := NewAtlasValidatorWithFactory(atlasFactory(&mockAtlasClient{
		projectsErr: fmt.Errorf("atlas: HTTP 401"),
	}))
	result, err := v.Validate(context.Background(), atlasDigestMatch())
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
	assert.Contains(t, result.Message, "rejected")
}

func TestAtlasValidator_NetworkError(t *testing.T) {
	v := NewAtlasValidatorWithFactory(atlasFactory(&mockAtlasClient{
		projectsErr: fmt.Errorf("dial tcp: connection refused"),
	}))
	result, err := v.Validate(context.Background(), atlasDigestMatch())
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
}

func TestAtlasValidator_MissingCredentials(t *testing.T) {
	v := NewAtlasValidator()
	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "kingfisher.mongodb.1",
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "cannot extract")
}

func TestAtlasValidator_DefaultEngineRegisters(t *testing.T) {
	e := NewDefaultEngine(1)
	assert.True(t, e.CanValidate("kingfisher.mongodb.1"))
	assert.True(t, e.CanValidate("kingfisher.mongodb.4"))
}
