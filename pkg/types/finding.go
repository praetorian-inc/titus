package types

import (
	"crypto/sha1" // #nosec G505 -- SHA1 is required for compatibility with NoseyParker finding IDs; not used as a cryptographic primitive.
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
)

// Finding groups matches with same (rule, groups) for deduplication.
type Finding struct {
	ID      string // SHA-1(rule_structural_id + '\0' + json(groups))
	RuleID  string
	Groups  [][]byte
	Matches []*Match // matches belonging to this finding
	// Score is the computed severity score for this finding. Nil indicates
	// the finding predates scoring (legacy datastores) or scoring was skipped.
	Score *Score
	// Owner identifies who owns or created the credential. Nil when
	// owner resolution was not performed or the API did not return identity data.
	Owner *OwnerInfo `json:"owner,omitempty"`
	// Resources lists specific assets accessible via the credential. Nil when
	// resource enumeration was not performed or the API returned nothing.
	Resources []ResourceInfo `json:"resources,omitempty"`
}

// ComputeFindingID computes content-based finding ID.
// Format: SHA-1(rule_structural_id + '\0' + json(groups))
func ComputeFindingID(ruleStructuralID string, groups [][]byte) string {
	// #nosec G401 -- SHA1 is used for content-addressing, not cryptographic integrity. Required for NoseyParker datastore compatibility.
	h := sha1.New()

	// rule_structural_id
	h.Write([]byte(ruleStructuralID))
	h.Write([]byte{0}) // null byte separator

	// JSON-encode groups for consistent representation
	// Note: json.Marshal sorts object keys, making this deterministic
	groupsJSON, _ := json.Marshal(groups)
	h.Write(groupsJSON)

	return hex.EncodeToString(h.Sum(nil))
}

// GroupMatchesByFinding joins stored matches to findings for reports and
// Explore. Prefer the structural ID; custom rules and older definitions may
// be absent from the current rule set, so retain the rule + groups fallback.
func GroupMatchesByFinding(findings []*Finding, matches []*Match, rules map[string]*Rule) map[string][]*Match {
	byID := make(map[string][]*Match, len(findings))
	for _, m := range matches {
		if r := rules[m.RuleID]; r != nil {
			id := ComputeFindingID(r.StructuralID, m.Groups)
			byID[id] = append(byID[id], m)
		}
	}

	// Build the secondary index only on a miss. Include known rules too:
	// a stored definition may differ from today's rule with the same ID.
	var fallback map[captureKey][]*Match
	for _, f := range findings {
		if _, ok := byID[f.ID]; ok {
			continue
		}
		if fallback == nil {
			fallback = make(map[captureKey][]*Match, len(matches))
			for _, m := range matches {
				key := captureKeyOf(m.RuleID, m.Groups)
				fallback[key] = append(fallback[key], m)
			}
		}
		if group := fallback[captureKeyOf(f.RuleID, f.Groups)]; len(group) > 0 {
			byID[f.ID] = group
		}
	}
	return byID
}

type captureKey struct {
	rule, values string
	count        int
}

// Preserve byte equality, including nil == empty within a capture. Lengths
// distinguish boundaries even when a capture contains arbitrary binary data.
func captureKeyOf(rule string, groups [][]byte) captureKey {
	if len(groups) == 1 {
		return captureKey{rule, string(groups[0]), 1}
	}
	var encoded []byte
	for _, group := range groups {
		encoded = binary.AppendUvarint(encoded, uint64(len(group)))
		encoded = append(encoded, group...)
	}
	return captureKey{rule, string(encoded), len(groups)}
}
