// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package randx

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRunePatterns(t *testing.T) {
	testCases := []struct {
		name        string
		runes       []rune
		shouldMatch string
	}{
		{"Alpha", Alpha, "[a-zA-Z]{52}"},
		{"AlphaLower", AlphaLower, "[a-z]{26}"},
		{"AlphaUpper", AlphaUpper, "[A-Z]{26}"},
		{"AlphaUpperVowels", AlphaUpperVowels, "[AEIOUY]{6}"},
		{"AlphaUpperNoVowels", AlphaUpperNoVowels, "[^AEIOUY]{20}"},
		{"AlphaNum", AlphaNum, "[a-zA-Z0-9]{62}"},
		{"AlphaLowerNum", AlphaLowerNum, "[a-z0-9]{36}"},
		{"AlphaUpperNum", AlphaUpperNum, "[A-Z0-9]{36}"},
		{"Numeric", Numeric, "[0-9]{10}"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			valid, err := regexp.Match(tc.shouldMatch, []byte(string(tc.runes)))
			assert.NoError(t, err)
			assert.True(t, valid)
		})
	}
}

func TestRuneSequenceMatchesPattern(t *testing.T) {
	testCases := []struct {
		name        string
		runes       []rune
		shouldMatch string
		length      int
	}{
		{"Alpha", Alpha, "[a-zA-Z]+", 25},
		{"AlphaLower", AlphaLower, "[a-z]+", 46},
		{"AlphaUpper", AlphaUpper, "[A-Z]+", 21},
		{"AlphaUpperVowels", AlphaUpperVowels, "[AEIOUY]+", 12},
		{"AlphaUpperNoVowels", AlphaUpperNoVowels, "[^AEIOUY]+", 42},
		{"AlphaNum", AlphaNum, "[a-zA-Z0-9]+", 123},
		{"AlphaLowerNum", AlphaLowerNum, "[a-z0-9]+", 41},
		{"AlphaUpperNum", AlphaUpperNum, "[A-Z0-9]+", 94914},
		{"Numeric", Numeric, "[0-9]+", 94914},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			seq, err := RuneSequence(tc.length, tc.runes)
			assert.NoError(t, err)
			assert.Equal(t, tc.length, len(seq))

			valid, err := regexp.Match(tc.shouldMatch, []byte(string(seq)))
			assert.NoError(t, err)
			assert.True(t, valid, "runes %s\nresult %s", tc.runes, string(seq))
		})
	}
}

func TestRuneSequenceIsPseudoUnique(t *testing.T) {
	if testing.Short() {
		t.SkipNow()
	}

	times := 100
	runes := []rune("ab")
	length := 32
	s := make(map[string]bool)

	for range times {
		k, err := RuneSequence(length, runes)
		assert.Nil(t, err)

		ks := string(k)
		_, ok := s[ks]
		assert.False(t, ok)

		if ok {
			return
		}

		s[ks] = true
	}
}

func BenchmarkTestInt64(b *testing.B) {
	length := 25

	pattern := []rune("abcdefghijklmnopqrstuvwxyz")
	for b.Loop() {
		_, _ = RuneSequence(length, pattern)
	}
}
