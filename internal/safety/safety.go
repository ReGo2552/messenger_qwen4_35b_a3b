// Package safety implements the Safety Number: a deterministic fingerprint
// of a conversation key pair, identical for both parties (Signal-style).
//
// Algorithm:
//  1. Collect the four public keys of both parties (Ed25519 + X25519 each).
//  2. Sort them lexicographically (canonical order, independent of which
//     party is "local"), concatenate and compute SHA-256.
//  3. Interpret the first 14 bytes of the hash as a big-endian integer,
//     render it in decimal, zero-pad to 35 digits and group the digits
//     into 7 blocks of 5 separated by spaces.
package safety

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"p2pchat/internal/identity"
)

const (
	// hashPrefixLen is how many bytes of the SHA-256 digest feed the number.
	hashPrefixLen = 14
	// digitCount is the zero-padded decimal length of the printed number.
	digitCount = 35
	// groupSize is the size of each printed digit block.
	groupSize = 5
)

// Number computes the Safety Number for the pair (mine, theirs). The result
// is symmetric: Number(a, b) == Number(b, a).
func Number(mine, theirs identity.PublicKeys) (string, error) {
	if err := mine.Validate(); err != nil {
		return "", fmt.Errorf("local keys: %w", err)
	}
	if err := theirs.Validate(); err != nil {
		return "", fmt.Errorf("remote keys: %w", err)
	}
	keys := [][]byte{mine.Ed25519, mine.X25519, theirs.Ed25519, theirs.X25519}
	sort.Slice(keys, func(i, j int) bool {
		return string(keys[i]) < string(keys[j])
	})
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if string(keys[i]) == string(keys[j]) {
				return "", fmt.Errorf("duplicate public key in pair (index %d and %d)", i, j)
			}
		}
	}

	var concat []byte
	for _, k := range keys {
		concat = append(concat, k...)
	}
	sum := sha256.Sum256(concat)
	return formatNumber(sum[:hashPrefixLen]), nil
}

// formatNumber renders a hash prefix as 35 zero-padded decimal digits
// grouped into blocks of 5.
func formatNumber(prefix []byte) string {
	n := new(big.Int).SetBytes(prefix)
	s := n.String()
	if len(s) > digitCount {
		// Unreachable for 14-byte prefixes; keep the function total.
		s = s[len(s)-digitCount:]
	}
	s = strings.Repeat("0", digitCount-len(s)) + s

	var b strings.Builder
	for i := 0; i < len(s); i += groupSize {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i : i+groupSize])
	}
	return b.String()
}
