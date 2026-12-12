// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRegexSpecification(t *testing.T) {
	inRanges := func(ranges ...[2]rune) func(r rune) bool {
		return func(r rune) bool {
			for _, rng := range ranges {
				if r >= rng[0] && r <= rng[1] {
					return true
				}
			}

			return false
		}
	}

	testCases := []struct {
		name    string
		regex   *regexp.Regexp
		allowed func(r rune) bool
	}{
		{"ShouldMatchVSCHAR", RegexSpecificationVSCHAR, inRanges([2]rune{0x20, 0x7E})},
		{"ShouldMatchNQCHAR", RegexSpecificationNQCHAR, inRanges([2]rune{0x21, 0x21}, [2]rune{0x23, 0x5B}, [2]rune{0x5D, 0x7E})},
		{"ShouldMatchNQSCHAR", RegexSpecificationNQSCHAR, inRanges([2]rune{0x20, 0x21}, [2]rune{0x23, 0x5B}, [2]rune{0x5D, 0x7E})},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for r := rune(0); r <= 0x2FF; r++ {
				assert.Equal(t, tc.allowed(r), tc.regex.MatchString(string(r)), "%U", r)
			}

			for _, value := range []string{"é", "日本", "🙂", "a b"} {
				assert.False(t, tc.regex.MatchString(value), value)
			}

			assert.False(t, tc.regex.MatchString(""))
		})
	}
}
