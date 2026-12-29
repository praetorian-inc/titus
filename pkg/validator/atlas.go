package validator

import (
	"context"
	"fmt"
	"strings"

	"github.com/praetorian-inc/titus/pkg/atlas"
	"github.com/praetorian-inc/titus/pkg/types"
)

// AtlasValidator checks whether MongoDB Atlas API key pairs are valid by
// calling the Atlas Admin API with digest auth (kingfisher.mongodb.1).
//
// kingfisher.mongodb.4 (service account tokens) is not yet supported:
// those require an OAuth client-credentials exchange that needs the
// client ID paired from a separate rule.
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
	switch ruleID {
	case "kingfisher.mongodb.1":
		return true
	}
	return false
}

func (v *AtlasValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	client := atlas.ClientFromMatch(ctx, match, v.clientFactory)
	if client == nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, "cannot extract Atlas API credentials"), nil
	}

	_, err := client.ListProjects(ctx)
	if err == nil {
		return types.NewValidationResult(types.StatusValid, 1.0, "valid Atlas API credentials"), nil
	}

	if strings.Contains(err.Error(), "HTTP 401") {
		return types.NewValidationResult(types.StatusInvalid, 1.0, "Atlas API credentials rejected"), nil
	}

	return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("Atlas API error: %v", err)), nil
}
