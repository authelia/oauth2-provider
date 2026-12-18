// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDigest(t *testing.T) {
	testCases := []struct {
		name      string
		algorithm string
		input     string
		expected  string
		err       error
	}{
		{"ShouldPassRFCExample", HashSHA256, testRFCDisclosureFamilyName, testRFCDisclosureFamilyNameDigest, nil},
		{"ShouldPassSHA384", HashSHA384, "abc", "ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP_W-2AhgcroefMI1i67KE0yCWn", nil},
		{"ShouldPassSHA512", HashSHA512, "abc", "3a81oZNherrMQXNJriBBMRLm-k6JqX6iCp7u5ktV05ohkpkqJ0_BqDa6PCOj_uu9RU1EI2Q86A4qmslPpUyknw", nil},
		{"ShouldFailUnknown", "md5", "abc", "", ErrHashAlgorithm},
		{"ShouldFailTruncated", "sha-256-32", "abc", "", ErrHashAlgorithm},
		{"ShouldFailCase", "SHA-256", "abc", "", ErrHashAlgorithm},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Digest(tc.algorithm, tc.input)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Empty(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}
