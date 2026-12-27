// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	jwt, _, _ := strings.Cut(testRFCSDJWT, "~")
	kb := "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"

	testCases := []struct {
		name        string
		have        string
		disclosures []string
		keyBinding  string
		err         error
	}{
		{"ShouldPassNoDisclosures", jwt + "~", nil, "", nil},
		{"ShouldPassDisclosures", jwt + "~" + testRFCDisclosureFamilyName + "~" + testRFCDisclosureArrayFR + "~", []string{testRFCDisclosureFamilyName, testRFCDisclosureArrayFR}, "", nil},
		{"ShouldPassKeyBindingNoDisclosures", jwt + "~" + kb, nil, kb, nil},
		{"ShouldPassKeyBindingDisclosures", jwt + "~" + testRFCDisclosureFamilyName + "~" + kb, []string{testRFCDisclosureFamilyName}, kb, nil},
		{"ShouldFailNoTilde", jwt, nil, "", ErrMalformed},
		{"ShouldFailEmptyDisclosure", jwt + "~" + testRFCDisclosureFamilyName + "~~" + testRFCDisclosureArrayFR + "~", nil, "", ErrMalformed},
		{"ShouldFailJWTDots", "abc.def~", nil, "", ErrMalformed},
		{"ShouldFailJWTEmptySegment", "abc..def~", nil, "", ErrMalformed},
		{"ShouldFailKeyBindingDots", jwt + "~abc", nil, "", ErrMalformed},
		{"ShouldFailEmpty", "", nil, "", ErrMalformed},
		{"ShouldFailInvalidDisclosure", jwt + "~!!!~", nil, "", ErrInvalidDisclosure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Parse(tc.have)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, jwt, actual.IssuerSignedJWT)
			assert.Equal(t, tc.keyBinding, actual.KeyBindingJWT)
			require.Len(t, actual.Disclosures, len(tc.disclosures))

			for i, encoded := range tc.disclosures {
				assert.Equal(t, encoded, actual.Disclosures[i].Encoded)
			}

			assert.Equal(t, tc.have, actual.String())
			assert.Equal(t, strings.TrimSuffix(tc.have, tc.keyBinding), actual.Compact())
		})
	}
}
