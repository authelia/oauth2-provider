// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package slicesx

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainsFold(t *testing.T) {
	testCases := []struct {
		name     string
		haystack []string
		needle   string
		expected bool
	}{
		{"ShouldFindExact", []string{"foo", "bar"}, "bar", true},
		{"ShouldFindUpperNeedle", []string{"foo", "bar"}, "BAR", true},
		{"ShouldFindMixedCase", []string{"fOo"}, "FoO", true},
		{"ShouldNotFindAbsent", []string{"foo", "bar"}, "baz", false},
		{"ShouldNotFindPrefix", []string{"foobar"}, "foo", false},
		{"ShouldNotFindInEmpty", []string{}, "foo", false},
		{"ShouldNotFindInNil", nil, "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ContainsFold(tc.haystack, tc.needle))
		})
	}
}
