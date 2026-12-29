// pkg/validator/cache.go
package validator

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"slices"
	"sync"

	"github.com/praetorian-inc/titus/pkg/types"
)

// ValidationCache stores verdicts by digest. The engine scopes each verdict
// to a rule and its validation inputs; standalone Get/Set use just the secret.
type ValidationCache struct {
	results map[string]*types.ValidationResult
	mu      sync.RWMutex
}

// NewValidationCache creates a new validation cache.
func NewValidationCache() *ValidationCache {
	return &ValidationCache{
		results: make(map[string]*types.ValidationResult),
	}
}

// Get retrieves a cached result for the given secret.
// Returns nil if not found.
func (c *ValidationCache) Get(secret []byte) *types.ValidationResult {
	return c.get(computeCacheKey(secret))
}

func (c *ValidationCache) get(key string) *types.ValidationResult {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.results[key]
}

// Set stores a validation result for the given secret.
func (c *ValidationCache) Set(secret []byte, result *types.ValidationResult) {
	c.set(computeCacheKey(secret), result)
}

func (c *ValidationCache) set(key string, result *types.ValidationResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.results[key] = result
}

// computeCacheKey returns SHA256 hash of secret as hex string.
func computeCacheKey(secret []byte) string {
	h := sha256.Sum256(secret)
	return hex.EncodeToString(h[:])
}

// A missing endpoint or companion credential must not mask a later complete
// match, or vice versa. Lengths keep arbitrary binary captures unambiguous.
func matchCacheKey(match *types.Match, v Validator) string {
	h := sha256.New()
	var size [8]byte
	writeSize := func(n int) {
		binary.LittleEndian.PutUint64(size[:], uint64(n))
		h.Write(size[:])
	}
	write := func(field []byte) {
		writeSize(len(field))
		h.Write(field)
	}
	write([]byte(match.RuleID))
	writeSize(len(match.Groups))
	for _, value := range match.Groups {
		write(value)
	}
	writeSize(len(match.NamedGroups))
	if len(match.NamedGroups) == 1 {
		for name, value := range match.NamedGroups {
			write([]byte(name))
			write(value)
		}
	} else {
		for _, name := range slices.Sorted(maps.Keys(match.NamedGroups)) {
			write([]byte(name))
			write(match.NamedGroups[name])
		}
	}
	// These validators consult only captures. Keep their cross-file cache hits,
	// but include snippet context by default for new and custom validators.
	switch v.(type) {
	case *HTTPValidator, *AzureStorageValidator, *PostgresValidator, *RabbitMQValidator,
		*BucketValidator, *SentryDSNValidator, *MySQLValidator, *GitHubAppTokenValidator:
	default:
		write(match.Snippet.Before)
		write(match.Snippet.Matching)
		write(match.Snippet.After)
	}
	return string(h.Sum(nil))
}
