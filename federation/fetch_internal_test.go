// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadBody(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		limit    int64
		expected []byte
		complete bool
	}{
		{"ShouldReadBodyOfTheLimit", "abcd", 4, []byte("abcd"), true},
		{"ShouldRefuseBodyOverTheLimit", "abcde", 4, nil, false},
		{"ShouldReadBodyWhenTheLimitIsTheLargestInt64", "abcde", math.MaxInt64, []byte("abcde"), true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, complete, err := readBody(t.Context(), strings.NewReader(tc.have), tc.limit)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, data)
			assert.Equal(t, tc.complete, complete)
		})
	}
}
