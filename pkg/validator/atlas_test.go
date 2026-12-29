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

func TestAtlasValidator_InvalidCredentials(t *testing.T) {
	v := NewAtlasValidatorWithFactory(atlasFactory(&mockAtlasClient{
		projectsErr: fmt.Errorf("projects: %w", atlas.ErrUnauthorized),
	}))
	result, err := v.Validate(context.Background(), atlasDigestMatch())
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
	assert.Contains(t, result.Message, "rejected")
}

func TestAtlasValidator_NetworkError(t *testing.T) {
	v := NewAtlasValidatorWithFactory(atlasFactory(&mockAtlasClient{
		projectsErr: fmt.Errorf("proxy declined HTTP 401: sensitive diagnostic"),
	}))
	result, err := v.Validate(context.Background(), atlasDigestMatch())
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.NotContains(t, result.Message, "sensitive diagnostic")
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

func TestAtlasServiceAccountContext(t *testing.T) {
	const secret = "mdb_sa_sk_synthetic"
	m := &types.Match{RuleID: "kingfisher.mongodb.4", Snippet: types.Snippet{Matching: []byte(secret)}}
	calls := 0
	engine := NewEngine(1, NewAtlasValidatorWithFactory(func(_ context.Context, method string, creds map[string]string) (atlas.API, error) {
		calls++
		assert.Equal(t, "service-account", method)
		assert.Equal(t, secret, creds["clientSecret"])
		if creds["clientID"] == "mdb_sa_id_rejected" {
			return nil, atlas.ErrUnauthorized
		}
		assert.Equal(t, "mdb_sa_id_example", creds["clientID"])
		return &mockAtlasClient{}, nil
	}))
	result := <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, types.StatusUndetermined, result.Status)
	require.Equal(t, MissingInputReason, result.Details["reason"])
	require.Contains(t, result.Message, "client ID")
	require.NotContains(t, result.Message, secret)
	require.Zero(t, calls)

	m.Snippet.Before = []byte("mdb_sa_id_example\n")
	m.Snippet.After = []byte("\nmdb_sa_id_example")
	result, err := engine.ValidateMatch(t.Context(), m)
	require.NoError(t, err)
	require.Equal(t, types.StatusValid, result.Status)
	require.Equal(t, 1, calls)

	m.Snippet.After = []byte("\nmdb_sa_id_rejected")
	result = <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, types.StatusUndetermined, result.Status)
	require.Equal(t, MissingInputReason, result.Details["reason"])
	require.Equal(t, 1, calls, "do not guess between accounts")

	m.Snippet.Before = nil
	result = <-engine.ValidateAsync(t.Context(), m)
	require.Equal(t, types.StatusInvalid, result.Status)
	require.Empty(t, InputWarning(result))
	require.Equal(t, 2, calls)
}
