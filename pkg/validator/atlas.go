package validator

import (
	"context"
	"errors"

	"github.com/praetorian-inc/titus/pkg/atlas"
	"github.com/praetorian-inc/titus/pkg/types"
)

// AtlasValidator checks API key pairs (Digest) and service accounts (OAuth)
// against the Atlas Admin API's list-projects endpoint.
type AtlasValidator struct {
	clientFactory atlas.ClientFactory
}

func NewAtlasValidator() *AtlasValidator {
	return &AtlasValidator{}
}

func NewAtlasValidatorWithFactory(factory atlas.ClientFactory) *AtlasValidator {
	return &AtlasValidator{clientFactory: factory}
}

func (v *AtlasValidator) Name() string { return "atlas" }

func (v *AtlasValidator) CanValidate(ruleID string) bool {
	return ruleID == "kingfisher.mongodb.1" || ruleID == "kingfisher.mongodb.4"
}

func (v *AtlasValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	client, err := atlas.ClientFromMatch(ctx, match, v.clientFactory)
	if err == nil {
		if client == nil {
			message := "cannot extract Atlas credentials: need a public and private API key"
			if match != nil && match.RuleID == "kingfisher.mongodb.4" {
				message = "cannot extract Atlas credentials: need one service account client ID (mdb_sa_id_) and its secret"
			}
			return types.NewValidationResult(types.StatusUndetermined, 0, message), nil
		}
		_, err = client.ListProjects(ctx)
	}
	if err == nil {
		return types.NewValidationResult(types.StatusValid, 1.0, "valid Atlas API credentials"), nil
	}

	if errors.Is(err, atlas.ErrUnauthorized) {
		return types.NewValidationResult(types.StatusInvalid, 1.0, "Atlas API credentials rejected"), nil
	}

	return types.NewValidationResult(types.StatusUndetermined, 0.5, "Atlas API could not confirm credentials"), nil
}
