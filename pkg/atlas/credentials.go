package atlas

import (
	"bytes"
	"context"
	"regexp"

	"github.com/praetorian-inc/titus/pkg/types"
)

// publicKeyPatterns recover an Atlas programmatic public key from the context
// surrounding a private key match.
//
// An Atlas public key is 8 lowercase letters (e.g. "yhltsvan"), paired with a
// lowercase-UUID private key. Every pattern requires mongodb/atlas or an
// explicit public-key label: [a-z]{8} alone matches ordinary prose.
//
// The third form covers `curl --user "{PUBLIC}:{PRIVATE}" --digest`, which is
// how the Atlas documentation demonstrates every API call.
var publicKeyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:mongodb|atlas)[_\-.]?(?:public|pub)(?:[_\-.]?key)?\s*[=:]\s*["']?([a-z]{8})\b`),
	regexp.MustCompile(`(?i)\bpublic[_\-.]?key\s*[=:]\s*["']?([a-z]{8})\b`),
	regexp.MustCompile(`--user\s+["']?([a-z]{8}):`),
}

// PrivateKeyPattern is the UUID an Atlas private key consists of.
var PrivateKeyPattern = regexp.MustCompile(`(?i)\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b`)

// ExtractPrivateKey returns the private key UUID from a kingfisher.mongodb.1
// match. It checks Groups first (the rule's single capture), then falls back
// to searching Snippet.Matching.
func ExtractPrivateKey(m *types.Match) string {
	if m == nil {
		return ""
	}
	for _, g := range m.Groups {
		if v := PrivateKeyPattern.Find(g); v != nil {
			return string(v)
		}
	}
	if v := PrivateKeyPattern.Find(m.Snippet.Matching); v != nil {
		return string(v)
	}
	return ""
}

// ExtractDigestCredentials extracts the public and private key pair used for
// kingfisher.mongodb.1 digest authentication.
//
// The public key is recovered from the snippet context (not NamedGroups, which
// only holds captures from the matching rule's own regex). When several pairs
// sit within the same snippet, the public key nearest the private key wins.
func ExtractDigestCredentials(m *types.Match) (pubKey, privKey string, ok bool) {
	if m == nil {
		return "", "", false
	}
	priv := ExtractPrivateKey(m)
	if priv == "" {
		return "", "", false
	}

	ctx := make([]byte, 0, len(m.Snippet.Before)+len(m.Snippet.Matching)+len(m.Snippet.After))
	ctx = append(ctx, m.Snippet.Before...)
	ctx = append(ctx, m.Snippet.Matching...)
	ctx = append(ctx, m.Snippet.After...)

	privPos := bytes.Index(ctx, []byte(priv))
	if privPos < 0 {
		privPos = len(m.Snippet.Before)
	}

	best, bestDist := "", -1
	for _, re := range publicKeyPatterns {
		for _, loc := range re.FindAllSubmatchIndex(ctx, -1) {
			if len(loc) < 4 || loc[2] < 0 {
				continue
			}
			cand := string(ctx[loc[2]:loc[3]])
			dist := privPos - loc[3]
			if dist < 0 {
				dist = (loc[2] - privPos) + 1
			}
			if bestDist < 0 || dist < bestDist {
				best, bestDist = cand, dist
			}
		}
	}
	if best == "" {
		return "", "", false
	}
	return best, priv, true
}

// ExtractServiceAccountToken extracts the bearer token used for
// kingfisher.mongodb.4 authentication.
func ExtractServiceAccountToken(m *types.Match) (token string, ok bool) {
	if m == nil {
		return "", false
	}
	tok := m.Snippet.Matching
	if len(tok) == 0 {
		return "", false
	}
	return string(tok), true
}

// ClientFromMatch selects the auth strategy based on m.RuleID, extracts
// credentials, and creates a client via the given factory. Returns nil on
// any credential extraction failure.
func ClientFromMatch(ctx context.Context, m *types.Match, factory ClientFactory) API {
	if m == nil {
		return nil
	}
	if factory == nil {
		factory = DefaultClientFactory
	}
	switch m.RuleID {
	case "kingfisher.mongodb.1":
		pub, priv, ok := ExtractDigestCredentials(m)
		if !ok {
			return nil
		}
		client, err := factory(ctx, "digest", map[string]string{
			"publicKey":  pub,
			"privateKey": priv,
		})
		if err != nil {
			return nil
		}
		return client
	case "kingfisher.mongodb.4":
		tok, ok := ExtractServiceAccountToken(m)
		if !ok {
			return nil
		}
		client, err := factory(ctx, "bearer", map[string]string{
			"token": tok,
		})
		if err != nil {
			return nil
		}
		return client
	default:
		return nil
	}
}
