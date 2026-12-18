// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelect(t *testing.T) {
	root := decodeTestJSON(t, testCredential)

	testCases := []struct {
		name     string
		root     any
		have     Pointer
		expected []any
	}{
		{"ShouldSelectName", root, Pointer{Key("name")}, []any{"Arthur Dent"}},
		{"ShouldSelectNested", root, Pointer{Key("address"), Key("street_address")}, []any{"42 Market Street"}},
		{"ShouldSelectWildcard", root, Pointer{Key("degrees"), Wildcard(), Key("type")}, []any{"Bachelor of Science", "Master of Science"}},
		{"ShouldSelectWildcardDroppingElementsWithoutKey", decodeTestJSON(t, testCredentialPartialDegrees), Pointer{Key("degrees"), Wildcard(), Key("type")}, []any{"Bachelor of Science", "Master of Science"}},
		{"ShouldSelectIndex", root, Pointer{Key("nationalities"), Index(1)}, []any{"Betelgeusian"}},
		{"ShouldSelectObject", root, Pointer{Key("address")}, []any{map[string]any{"street_address": "42 Market Street", "locality": "Milliways", "postal_code": "12345"}}},
		{"ShouldSelectWildcardElements", root, Pointer{Key("nationalities"), Wildcard()}, []any{"British", "Betelgeusian"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.have.Select(tc.root)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestSelectErrors(t *testing.T) {
	root := decodeTestJSON(t, testCredential)

	testCases := []struct {
		name string
		root any
		have Pointer
		err  error
	}{
		{"ShouldFailKeyOnString", root, Pointer{Key("name"), Key("x")}, ErrNotObject},
		{"ShouldFailWildcardOnObject", root, Pointer{Key("address"), Wildcard()}, ErrNotArray},
		{"ShouldFailIndexOnObject", root, Pointer{Key("address"), Index(0)}, ErrNotArray},
		{"ShouldFailMissingKey", root, Pointer{Key("missing")}, ErrNoSelection},
		{"ShouldFailIndexOutOfRange", root, Pointer{Key("nationalities"), Index(5)}, ErrNoSelection},
		{"ShouldFailMissingNestedKey", root, Pointer{Key("degrees"), Wildcard(), Key("missing")}, ErrNoSelection},
		{"ShouldFailMixedElements", decodeTestJSON(t, testCredentialMixedDegrees), Pointer{Key("degrees"), Wildcard(), Key("type")}, ErrNotObject},
		{"ShouldFailRootNotObject", []any{"a"}, Pointer{Key("a")}, ErrNotObject},
		{"ShouldFailInvalidPointer", root, Pointer{}, ErrEmptyPointer},
		{"ShouldFailZeroComponent", root, Pointer{Key("name"), {}}, ErrInvalidComponent},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.have.Select(tc.root)

			assert.ErrorIs(t, err, tc.err)
			assert.Nil(t, actual)
		})
	}
}

func TestSelectJSONNumber(t *testing.T) {
	var pointer Pointer

	require.NoError(t, json.Unmarshal([]byte(`["nationalities",1]`), &pointer))

	expected, err := New("nationalities", json.Number("1"))

	require.NoError(t, err)
	assert.Equal(t, expected, pointer)

	actual, err := expected.Select(decodeTestJSON(t, testCredential))

	require.NoError(t, err)
	assert.Equal(t, []any{"Betelgeusian"}, actual)
}

func decodeTestJSON(t *testing.T, value string) any {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader([]byte(value)))
	decoder.UseNumber()

	var root any

	require.NoError(t, decoder.Decode(&root))

	return root
}
