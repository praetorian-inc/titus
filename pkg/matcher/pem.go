package matcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
)

// matchesPEMDigest only excludes a single complete fixture. Never let a known
// key hide a second block or unparsed data in the same match.
func matchesPEMDigest(text []byte, digest string) bool {
	if !bytes.HasPrefix(text, []byte("-----BEGIN ")) || bytes.Count(text, []byte("-----BEGIN ")) != 1 {
		return false
	}
	if bytes.Contains(text, []byte(`\n`)) {
		text = bytes.ReplaceAll(text, []byte(`\r\n`), []byte{'\n'})
		text = bytes.ReplaceAll(text, []byte(`\n`), []byte{'\n'})
	}
	block, rest := pem.Decode(text)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	sum := sha256.Sum256(block.Bytes)
	var encoded [sha256.Size * 2]byte
	hex.Encode(encoded[:], sum[:])
	return string(encoded[:]) == digest
}
