package validator

import "github.com/praetorian-inc/titus/pkg/types"

// MissingInputReason identifies an incomplete finding, not a rejected credential
// or a provider failure. Message explains which inputs the validator needs.
const MissingInputReason = "missing_input"

// ManualValidationReason means the credential needs a manual check. Adding
// context cannot enable a validator we don't have.
const ManualValidationReason = "manual_validation"

func unavailable(ruleID string) *types.ValidationResult {
	if ruleID == "np.jamf.1" {
		r := types.NewValidationResult(types.StatusUndetermined, 0,
			"verify manually with the Jamf Pro instance URL; client secrets need a client ID and passwords need a username")
		r.Details["reason"] = ManualValidationReason
		return r
	}
	return types.NewValidationResult(types.StatusUndetermined, 0, "no validator available")
}

// InputWarning returns only actionable diagnostics, never provider responses.
func InputWarning(r *types.ValidationResult) string {
	if r != nil && r.Status == types.StatusUndetermined {
		switch r.Details["reason"] {
		case MissingInputReason, ManualValidationReason:
			return r.Message
		}
	}
	return ""
}

// Only pass field names or fixed descriptions, never captured values, URLs or
// provider errors. The CLI prints these diagnostics even without --verbose.
func missingInput(description string) *types.ValidationResult {
	result := types.NewValidationResult(types.StatusUndetermined, 0, "cannot validate: "+description)
	result.Details["reason"] = MissingInputReason
	return result
}

// Parsers must distinguish absent fields from malformed or unsafe inputs.
type missingField string

func (e missingField) Error() string { return string(e) }

func parseFailure(err error, message string) *types.ValidationResult {
	if field, ok := err.(missingField); ok {
		return missingInput(string(field))
	}
	// Parser errors can include an entire credential-bearing URL.
	return types.NewValidationResult(types.StatusUndetermined, 0, "cannot validate: "+message)
}
