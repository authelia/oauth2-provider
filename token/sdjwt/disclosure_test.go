// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDisclosureDigestUsesOriginalEncoding(t *testing.T) {
	encodings := []string{testRFCDisclosureFamilyName, testRFCDisclosureFamilyNameEscaped, testRFCDisclosureFamilyNameCompact, testRFCDisclosureFamilyNameNewlines}

	digests := map[string]struct{}{}

	for _, encoded := range encodings {
		disclosure, err := DecodeDisclosure(encoded)

		require.NoError(t, err)
		assert.Equal(t, encoded, disclosure.Encoded)
		assert.Equal(t, "_26bc4LT-ac6q2KI6cBW5es", disclosure.Salt)
		assert.Equal(t, "family_name", disclosure.Name)
		assert.False(t, disclosure.IsArrayElement)
		assert.Equal(t, "Möbius", disclosure.Value)

		digest, err := Digest(HashSHA256, disclosure.Encoded)

		require.NoError(t, err)

		digests[digest] = struct{}{}
	}

	assert.Len(t, digests, len(encodings))
	assert.Contains(t, digests, testRFCDisclosureFamilyNameDigest)
}

func TestDecodeDisclosure(t *testing.T) {
	encode := func(value string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(value))
	}

	testCases := []struct {
		name     string
		have     string
		expected *Disclosure
		err      error
	}{
		{"ShouldPassArrayElement", testRFCDisclosureArrayFR, &Disclosure{Encoded: testRFCDisclosureArrayFR, Salt: "lklxF5jMYlGTPUovMNIvCA", IsArrayElement: true, Value: "FR"}, nil},
		{"ShouldPassNumber", encode(`["s","n",12345678901234567890]`), &Disclosure{Encoded: encode(`["s","n",12345678901234567890]`), Salt: "s", Name: "n", Value: json.Number("12345678901234567890")}, nil},
		{"ShouldPassNull", encode(`["s","n",null]`), &Disclosure{Encoded: encode(`["s","n",null]`), Salt: "s", Name: "n"}, nil},
		{"ShouldFailObject", encode(`{"a":1}`), nil, ErrInvalidDisclosure},
		{"ShouldFailLengthOne", encode(`["s"]`), nil, ErrInvalidDisclosure},
		{"ShouldFailLengthFour", encode(`["s","n","v","x"]`), nil, ErrInvalidDisclosure},
		{"ShouldFailSaltNumber", encode(`[1,"n","v"]`), nil, ErrInvalidDisclosure},
		{"ShouldFailNameNumber", encode(`["s",1,"v"]`), nil, ErrInvalidDisclosure},
		{"ShouldFailRepeatedMember", encode(`["s","n",{"a":1,"a":2}]`), nil, ErrInvalidDisclosure},
		{"ShouldFailTrailingData", encode(`["s","n","v"] 1`), nil, ErrInvalidDisclosure},
		{"ShouldFailTrailingCloseBracket", encode(`["s","n","v"]]`), nil, ErrInvalidDisclosure},
		{"ShouldFailTrailingCloseBrace", encode(`["s","n","v"]}`), nil, ErrInvalidDisclosure},
		{"ShouldFailTrailingLineFeed", encode(`["s","n","v"]`) + "\n", nil, ErrInvalidDisclosure},
		{"ShouldFailEmbeddedCRLF", encode(`["s","n","v"]`)[:8] + "\r\n" + encode(`["s","n","v"]`)[8:], nil, ErrInvalidDisclosure},
		{"ShouldFailNotJSON", encode(`nope`), nil, ErrInvalidDisclosure},
		{"ShouldFailBase64", "!!!", nil, ErrInvalidDisclosure},
		{"ShouldFailPadding", base64.URLEncoding.EncodeToString([]byte(`["s","n","v"]`)), nil, ErrInvalidDisclosure},
		{"ShouldFailEmpty", "", nil, ErrInvalidDisclosure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := DecodeDisclosure(tc.have)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestNewDisclosure(t *testing.T) {
	name := "family_name"

	disclosure, err := NewDisclosure("_26bc4LT-ac6q2KI6cBW5es", &name, "Möbius")

	require.NoError(t, err)
	assert.Equal(t, testRFCDisclosureFamilyNameCompact, disclosure.Encoded)
	assert.Equal(t, "family_name", disclosure.Name)

	element, err := NewDisclosure("lklxF5jMYlGTPUovMNIvCA", nil, "FR")

	require.NoError(t, err)
	assert.True(t, element.IsArrayElement)
	assert.Equal(t, []any{"lklxF5jMYlGTPUovMNIvCA", "FR"}, decodeTestDisclosureArray(t, element.Encoded))

	reserved, array := ClaimSD, ArrayElementKey

	testCases := []struct {
		name     string
		salt     string
		claim    *string
		value    any
		expected error
	}{
		{"ShouldRejectTheReservedDigestsClaim", "salt", &reserved, "x", ErrReservedClaimName},
		{"ShouldRejectTheReservedArrayElementKey", "salt", &array, "x", ErrReservedClaimName},
		{"ShouldRejectAnEmptySalt", "", &name, "x", ErrInvalidDisclosure},
		{"ShouldRejectARepeatedMember", "salt", &name, json.RawMessage(`{"a":1,"a":2}`), ErrInvalidDisclosure},
		{"ShouldRejectAValueWhichIsNotJSON", "salt", &name, func() {}, ErrInvalidDisclosure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewDisclosure(tc.salt, tc.claim, tc.value)

			assert.ErrorIs(t, err, tc.expected)
		})
	}
}

func decodeTestDisclosureArray(t *testing.T, encoded string) []any {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	require.NoError(t, err)

	var value []any

	require.NoError(t, json.Unmarshal(raw, &value))

	return value
}
