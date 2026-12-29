// pkg/validator/engine.go
package validator

import (
	"context"
	"fmt"

	"github.com/praetorian-inc/titus/pkg/types"
)

// NewDefaultEngine creates a validation engine pre-loaded with all built-in validators.
// This is the single source of truth for validator registration.
func NewDefaultEngine(workers int) *Engine {
	var validators []Validator

	// Go validators (complex multi-credential validation)
	validators = append(validators, NewAWSValidator())
	validators = append(validators, NewSauceLabsValidator())
	validators = append(validators, NewTwilioValidator())
	validators = append(validators, NewAzureStorageValidator())
	validators = append(validators, NewAzureADValidator())
	validators = append(validators, NewMongoDBValidator())
	validators = append(validators, NewPostgresValidator())
	validators = append(validators, NewMySQLValidator())
	validators = append(validators, NewRedisValidator())
	validators = append(validators, NewSentryDSNValidator())
	validators = append(validators, NewJenkinsValidator())
	validators = append(validators, NewBrowserStackValidator())
	validators = append(validators, NewAmplitudeValidator())
	validators = append(validators, NewShopifyValidator())
	validators = append(validators, NewHelpScoutValidator())
	validators = append(validators, NewCypressValidator())
	validators = append(validators, NewKeenIOValidator())
	validators = append(validators, NewBranchIOValidator())
	validators = append(validators, NewZendeskValidator())
	validators = append(validators, NewWPEngineValidator())
	validators = append(validators, NewRabbitMQValidator())
	validators = append(validators, NewMattermostValidator())
	validators = append(validators, NewTrueNASValidator())
	validators = append(validators, NewGitHubAppTokenValidator())
	validators = append(validators, NewPubNubValidator())
	validators = append(validators, NewAtlassianValidator())
	validators = append(validators, NewConfluentValidator())
	validators = append(validators, NewLookerValidator())
	validators = append(validators, NewGCPValidator())
	validators = append(validators, NewGCSValidator())
	validators = append(validators, NewFreshdeskValidator())
	validators = append(validators, NewHashiCorpValidator())
	validators = append(validators, NewCoverallsValidator())
	validators = append(validators, NewAzureSearchValidator())
	validators = append(validators, NewAppSyncValidator())
	validators = append(validators, NewPlanetScaleValidator())
	validators = append(validators, NewS3Validator())
	validators = append(validators, NewAtlasValidator())

	// Embedded YAML validators
	embedded, err := LoadEmbeddedValidators()
	if err == nil {
		validators = append(validators, embedded...)
	}

	return NewEngine(workers, validators...)
}

// Engine coordinates validation across multiple validators with caching.
type Engine struct {
	validators []Validator
	cache      *ValidationCache
	workers    int
	sem        chan struct{} // semaphore for bounded concurrency
}

// NewEngine creates a validation engine with registered validators.
func NewEngine(workers int, validators ...Validator) *Engine {
	if workers <= 0 {
		workers = 4
	}
	return &Engine{
		validators: validators,
		cache:      NewValidationCache(),
		workers:    workers,
		sem:        make(chan struct{}, workers),
	}
}

// ValidateMatch validates a match using the appropriate validator.
// Checks cache first, then finds and invokes matching validator.
func (e *Engine) ValidateMatch(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	// Extract secret value from match
	secret := extractSecret(match)
	if len(secret) == 0 {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no secret value found in match"), nil
	}

	// Check cache first
	key := matchCacheKey(match, secret)
	if cached := e.cache.get(key); cached != nil {
		return cached, nil
	}

	return e.validateSync(ctx, match, key)
}

// ValidateUncached bounds concurrent calls without consulting or populating
// the engine's secret cache. Use for independent requests on a warm worker.
func (e *Engine) ValidateUncached(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	if len(extractSecret(match)) == 0 {
		return types.NewValidationResult(types.StatusUndetermined, 0, "no secret value found in match"), nil
	}
	return e.validateSync(ctx, match, "")
}

// CanValidate reports whether any registered validator can handle the given rule ID.
func (e *Engine) CanValidate(ruleID string) bool {
	for _, v := range e.validators {
		if v.CanValidate(ruleID) {
			return true
		}
	}
	return false
}

// extractSecret extracts the secret value from a match for caching purposes.
// Prefers named group "secret", falls back to matching snippet.
func extractSecret(match *types.Match) []byte {
	// Prefer the named "secret" group if available
	if match.NamedGroups != nil {
		if secret, ok := match.NamedGroups["secret"]; ok && len(secret) > 0 {
			return secret
		}
		// Also check common alternative names
		for _, name := range []string{"token", "key", "password", "secret_key", "api_key"} {
			if value, ok := match.NamedGroups[name]; ok && len(value) > 0 {
				return value
			}
		}
	}
	// Fall back to matching snippet
	return match.Snippet.Matching
}

// ValidateAsync submits a match for async validation.
// Returns immediately with a channel that will receive the result.
func (e *Engine) ValidateAsync(ctx context.Context, match *types.Match) <-chan *types.ValidationResult {
	result := make(chan *types.ValidationResult, 1)

	// Extract secret value
	secret := extractSecret(match)
	if len(secret) == 0 {
		result <- types.NewValidationResult(types.StatusUndetermined, 0, "no secret value found")
		close(result)
		return result
	}

	// Check cache first (fast path - no goroutine needed)
	key := matchCacheKey(match, secret)
	if cached := e.cache.get(key); cached != nil {
		result <- cached
		close(result)
		return result
	}

	// Submit for async validation
	go func() {
		defer close(result)

		// Acquire semaphore (bounded concurrency)
		select {
		case e.sem <- struct{}{}:
			defer func() { <-e.sem }()
		case <-ctx.Done():
			result <- types.NewValidationResult(types.StatusUndetermined, 0, "context cancelled")
			return
		}

		// Re-check cache (another goroutine may have validated)
		if cached := e.cache.get(key); cached != nil {
			result <- cached
			return
		}

		// Perform validation
		r, _ := e.validateSync(ctx, match, key)
		result <- r
	}()

	return result
}

// validateSync stores the verdict only when given a cache key.
func (e *Engine) validateSync(ctx context.Context, match *types.Match, key string) (*types.ValidationResult, error) {
	for _, v := range e.validators {
		if v.CanValidate(match.RuleID) {
			// Only uncached calls need a slot here: ValidateAsync already
			// holds one and ValidateMatch retains its synchronous contract.
			if key == "" {
				select {
				case e.sem <- struct{}{}:
					defer func() { <-e.sem }()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			result, err := v.Validate(ctx, match)
			if err != nil {
				return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("validation error: %v", err)), nil
			}
			if key != "" {
				e.cache.set(key, result)
			}
			return result, nil
		}
	}
	return types.NewValidationResult(types.StatusUndetermined, 0, "no validator available"), nil
}
