// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package randx generates random sequences.
package randx

import (
	"crypto/rand"
	"math/big"
)

// random function.

// RuneSequence returns a random sequence using the defined allowed runes.
func RuneSequence(l int, allowedRunes []rune) (seq []rune, err error) {
	c := big.NewInt(int64(len(allowedRunes)))
	seq = make([]rune, l)

	var r *big.Int

	for i := 0; i < l; i++ {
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
