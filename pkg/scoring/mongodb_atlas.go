package scoring

import (
	"context"

	"github.com/praetorian-inc/titus/pkg/atlas"
	"github.com/praetorian-inc/titus/pkg/types"
)

// atlasOrgOwnerCondition fires when the key holds the ORG_OWNER role in any
// organization. Implements networkCondition (requires --score-scope).
type atlasOrgOwnerCondition struct {
	clientFactory atlas.ClientFactory
}

func (c *atlasOrgOwnerCondition) markDynamic() {}

func (c *atlasOrgOwnerCondition) Evaluate(ctx context.Context, m *types.Match) (bool, error) {
	if m == nil {
		return false, nil
	}
	client, err := atlas.ClientFromMatch(ctx, m, c.clientFactory)
	if err != nil || client == nil {
		return false, nil
	}
	orgs, err := client.ListOrgs(ctx)
	if err != nil {
		return false, nil
	}
	for _, org := range orgs {
		for _, role := range org.Roles {
			if role == "ORG_OWNER" {
				return true, nil
			}
		}
	}
	return false, nil
}

// atlasProjectReadOnlyCondition fires when the key has access to at least one
// project AND every role across every project is read-only.
type atlasProjectReadOnlyCondition struct {
	clientFactory atlas.ClientFactory
}

func (c *atlasProjectReadOnlyCondition) markDynamic() {}

func (c *atlasProjectReadOnlyCondition) Evaluate(ctx context.Context, m *types.Match) (bool, error) {
	if m == nil {
		return false, nil
	}
	client, err := atlas.ClientFromMatch(ctx, m, c.clientFactory)
	if err != nil || client == nil {
		return false, nil
	}
	projects, err := client.ListProjects(ctx)
	if err != nil {
		return false, nil
	}
	if len(projects) == 0 {
		return false, nil
	}
	for _, proj := range projects {
		for _, role := range proj.Roles {
			if !isAtlasReadOnlyProjectRole(role) {
				return false, nil
			}
		}
	}
	return true, nil
}

func isAtlasReadOnlyProjectRole(role string) bool {
	switch role {
	case "GROUP_READ_ONLY", "GROUP_DATA_ACCESS_READ_ONLY":
		return true
	default:
		return false
	}
}

// MongoDBAtlasGoScorer returns a *Scorer targeting MongoDB Atlas API key rules.
//
// Targets kingfisher.mongodb.1 (API key pair, digest auth) and
// kingfisher.mongodb.4 (service account, OAuth client credentials).
func MongoDBAtlasGoScorer() *Scorer {
	return &Scorer{
		Name:    "mongodb-atlas-scope",
		RuleIDs: []string{"kingfisher.mongodb.1", "kingfisher.mongodb.4"},
		Modifiers: []Modifier{
			{
				Name:      "atlas-org-admin",
				Priority:  90,
				Kind:      ModifierKindSetScore,
				Value:     90,
				Condition: &atlasOrgOwnerCondition{},
			},
			{
				Name:      "atlas-project-read-only",
				Priority:  70,
				Kind:      ModifierKindDelta,
				Value:     -20,
				Condition: &atlasProjectReadOnlyCondition{},
			},
		},
	}
}
