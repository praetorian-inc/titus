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
// The third form captures the username of a curl request in --digest mode.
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

	privPos := len(m.Snippet.Before)
	if i := bytes.Index(m.Snippet.Matching, []byte(priv)); i >= 0 {
		privPos += i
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

var serviceAccountID = regexp.MustCompile(`\bmdb_sa_id_[A-Za-z0-9_-]+`)

// ExtractServiceAccountCredentials pairs a matched secret only with a unique
// client ID. Repeated references to the same ID are unambiguous.
func ExtractServiceAccountCredentials(m *types.Match) (id, secret string, ok bool) {
	if m == nil || !bytes.HasPrefix(m.Snippet.Matching, []byte("mdb_sa_sk_")) {
		return "", "", false
	}
	for _, part := range [][]byte{m.Snippet.Before, m.Snippet.After} {
		for _, candidate := range serviceAccountID.FindAll(part, -1) {
			if id != "" && id != string(candidate) {
				return "", "", false
			}
			id = string(candidate)
		}
	}
	return id, string(m.Snippet.Matching), id != ""
}

// ClientFromMatch selects the auth strategy based on m.RuleID, extracts
// credentials, and creates a client via the given factory. A nil client with no
// error means there were insufficient credentials to attempt authentication.
func ClientFromMatch(ctx context.Context, m *types.Match, factory ClientFactory) (API, error) {
	if m == nil {
		return nil, nil
	}
	if factory == nil {
		factory = DefaultClientFactory
	}
	switch m.RuleID {
	case "kingfisher.mongodb.1":
		pub, priv, ok := ExtractDigestCredentials(m)
		if !ok {
			return nil, nil
		}
		return factory(ctx, "digest", map[string]string{
			"publicKey":  pub,
			"privateKey": priv,
		})
	case "kingfisher.mongodb.4":
		id, secret, ok := ExtractServiceAccountCredentials(m)
		if !ok {
			return nil, nil
		}
		return factory(ctx, "service-account", map[string]string{
			"clientID":     id,
			"clientSecret": secret,
		})
	default:
		return nil, nil
	}
}
