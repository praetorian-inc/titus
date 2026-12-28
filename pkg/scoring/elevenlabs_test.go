package scoring

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuiltinElevenLabsScorer_IsRegisteredForRule(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	assert.Equal(t, "elevenlabs-key-scope", s.Name)

	got := make(map[string]Modifier, len(s.Modifiers))
	for _, m := range s.Modifiers {
		got[m.Name] = m
	}
	for _, name := range []string{
		"paid-tier", "enterprise-tier", "has-cloned-voices",
		"free-tier", "no-cloned-voices", "revoked-key",
	} {
		assert.Contains(t, got, name)
	}
}

func TestBuiltinElevenLabsScorer_SubscriptionModifiersShareOneRequest(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	subModifiers := []string{"paid-tier", "enterprise-tier", "free-tier", "revoked-key"}
	for _, m := range s.Modifiers {
		if !contains(subModifiers, m.Name) {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.Truef(t, ok, "modifier %q should be http-backed", m.Name)
		assert.Equal(t, "https://api.elevenlabs.io/v1/user/subscription", cond.url, "modifier %q", m.Name)
		assert.Equal(t, "GET", cond.method, "modifier %q", m.Name)
		assert.Equal(t, "header", cond.auth.Type, "modifier %q", m.Name)
		assert.Equal(t, "xi-api-key", cond.auth.HeaderName, "modifier %q", m.Name)
		assert.Equal(t, "token", cond.auth.SecretGroup, "modifier %q", m.Name)
	}
}

func TestBuiltinElevenLabsScorer_VoiceModifiersShareOneRequest(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	voiceModifiers := []string{"has-cloned-voices", "no-cloned-voices"}
	for _, m := range s.Modifiers {
		if !contains(voiceModifiers, m.Name) {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.Truef(t, ok, "modifier %q should be http-backed", m.Name)
		assert.Equal(t, "https://api.elevenlabs.io/v1/voices", cond.url, "modifier %q", m.Name)
		assert.Equal(t, "GET", cond.method, "modifier %q", m.Name)
		assert.Equal(t, "header", cond.auth.Type, "modifier %q", m.Name)
		assert.Equal(t, "xi-api-key", cond.auth.HeaderName, "modifier %q", m.Name)
		assert.Equal(t, "token", cond.auth.SecretGroup, "modifier %q", m.Name)
	}
}

func TestBuiltinElevenLabsScorer_RevokedKeyIsLowestPriority(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	prio := make(map[string]int, len(s.Modifiers))
	for _, m := range s.Modifiers {
		prio[m.Name] = m.Priority
	}
	for name, p := range prio {
		if name == "revoked-key" {
			continue
		}
		assert.Less(t, prio["revoked-key"], p,
			"revoked-key must evaluate last; %q has lower or equal priority", name)
	}
}

func TestBuiltinElevenLabsScorer_OnlyRevokedUsesSetScore(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	found := false
	for _, m := range s.Modifiers {
		if m.Kind == ModifierKindSetScore {
			found = true
			assert.Equal(t, "revoked-key", m.Name,
				"only revoked-key should use set_score")
		}
	}
	assert.True(t, found, "revoked-key should use set_score")
}

func TestBuiltinElevenLabsScorer_PaidTierIsNegated(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	for _, m := range s.Modifiers {
		if m.Name != "paid-tier" {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.True(t, ok)
		_, ok = cond.firesWhen.(*negatedLeaf)
		assert.True(t, ok, "paid-tier should use negative: true")
		return
	}
	t.Fatal("paid-tier modifier not found")
}

func TestBuiltinElevenLabsScorer_FreeTierChecksTierField(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	for _, m := range s.Modifiers {
		if m.Name != "free-tier" {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.True(t, ok)
		leaf, ok := cond.firesWhen.(*jsonPathEqualsLeaf)
		require.True(t, ok, "free-tier should use json_path_equals")
		assert.Equal(t, ".tier", leaf.Path)
		assert.Equal(t, "free", leaf.Value)
		return
	}
	t.Fatal("free-tier modifier not found")
}

func TestBuiltinElevenLabsScorer_EnterpriseTierChecksTierField(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	for _, m := range s.Modifiers {
		if m.Name != "enterprise-tier" {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.True(t, ok)
		leaf, ok := cond.firesWhen.(*jsonPathEqualsLeaf)
		require.True(t, ok, "enterprise-tier should use json_path_equals")
		assert.Equal(t, ".tier", leaf.Path)
		assert.Equal(t, "enterprise", leaf.Value)
		return
	}
	t.Fatal("enterprise-tier modifier not found")
}

func TestBuiltinElevenLabsScorer_HasClonedVoicesUsesBodyContains(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	for _, m := range s.Modifiers {
		if m.Name != "has-cloned-voices" {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.True(t, ok)
		leaf, ok := cond.firesWhen.(*responseBodyContainsLeaf)
		require.True(t, ok, "has-cloned-voices should use response_body_contains")
		assert.Equal(t, `"cloned"`, leaf.Value)
		return
	}
	t.Fatal("has-cloned-voices modifier not found")
}

func TestBuiltinElevenLabsScorer_NoClonedVoicesIsNegated(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	for _, m := range s.Modifiers {
		if m.Name != "no-cloned-voices" {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.True(t, ok)
		neg, ok := cond.firesWhen.(*negatedLeaf)
		require.True(t, ok, "no-cloned-voices should use negative: true")
		leaf, ok := neg.inner.(*responseBodyContainsLeaf)
		require.True(t, ok, "no-cloned-voices inner should be response_body_contains")
		assert.Equal(t, `"cloned"`, leaf.Value)
		return
	}
	t.Fatal("no-cloned-voices modifier not found")
}

func TestBuiltinElevenLabsScorer_RevokedKeyIs401Only(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	for _, m := range s.Modifiers {
		if m.Name != "revoked-key" {
			continue
		}
		cond, ok := m.Condition.(*httpCondition)
		require.True(t, ok)
		leaf, ok := cond.firesWhen.(*statusCodeLeaf)
		require.True(t, ok, "revoked-key should use status_code (not status_code_in)")
		assert.Equal(t, 401, leaf.Code)
		return
	}
	t.Fatal("revoked-key modifier not found")
}

func TestBuiltinElevenLabsScorer_ModifierCount(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	assert.Len(t, s.Modifiers, 6)
}

func TestBuiltinElevenLabsScorer_PriorityOrdering(t *testing.T) {
	s := builtinScorerFor(t, "kingfisher.elevenlabs.1")
	prio := make(map[string]int, len(s.Modifiers))
	for _, m := range s.Modifiers {
		prio[m.Name] = m.Priority
	}
	assert.Greater(t, prio["paid-tier"], prio["enterprise-tier"])
	assert.Greater(t, prio["enterprise-tier"], prio["has-cloned-voices"])
	assert.Greater(t, prio["has-cloned-voices"], prio["free-tier"])
	assert.Greater(t, prio["free-tier"], prio["no-cloned-voices"])
	assert.Greater(t, prio["no-cloned-voices"], prio["revoked-key"])
}

func contains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
