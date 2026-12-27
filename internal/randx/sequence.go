// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package randx

import (
	"crypto/rand"
	"math/big"
)

// RuneSequence returns a random sequence using the defined allowed runes.
func RuneSequence(l int, allowedRunes []rune) (seq []rune, err error) {
	c := big.NewInt(int64(len(allowedRunes)))
	seq = make([]rune, l)

	var r *big.Int

	for i := range l {
		// ASVS v5.0.0-11.5.1, v5.0.0-6.5.3: Each rune is chosen by a cryptographically secure generator, without modulo
		// bias. The length and the alphabet of the caller decide the entropy.
		if r, err = rand.Int(rander, c); err != nil {
			return seq, err
		}

		rn := allowedRunes[r.Uint64()]
		seq[i] = rn
	}

	return seq, nil
}

// MustString returns a random string sequence using the defined runes. Panics on error.
func MustString(l int, allowedRunes []rune) string {
	if seq, err := RuneSequence(l, allowedRunes); err != nil {
		panic(err)
	} else {
		return string(seq)
	}
}
