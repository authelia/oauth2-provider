// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPointerUnmarshalJSON(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected Pointer
		err      error
	}{
		{"ShouldPassKey", `["name"]`, Pointer{Key("name")}, nil},
		{"ShouldPassWildcard", `["degrees",null,"type"]`, Pointer{Key("degrees"), Wildcard(), Key("type")}, nil},
		{"ShouldPassIndex", `["nationalities",1]`, Pointer{Key("nationalities"), Index(1)}, nil},
		{"ShouldPassIndexZero", `["nationalities",0]`, Pointer{Key("nationalities"), Index(0)}, nil},
		{"ShouldFailEmpty", `[]`, nil, ErrEmptyPointer},
		{"ShouldFailNegativeIndex", `["a",-1]`, nil, ErrInvalidComponent},
		{"ShouldFailFraction", `["a",1.5]`, nil, ErrInvalidComponent},
		{"ShouldFailExponent", `["a",1e2]`, nil, ErrInvalidComponent},
		{"ShouldFailBoolean", `["a",true]`, nil, ErrInvalidComponent},
		{"ShouldFailObject", `["a",{}]`, nil, ErrInvalidComponent},
		{"ShouldFailArray", `["a",[]]`, nil, ErrInvalidComponent},
		{"ShouldFailString", `"a"`, nil, ErrInvalidComponent},
		{"ShouldFailNull", `null`, nil, ErrInvalidComponent},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual Pointer

			err := json.Unmarshal([]byte(tc.have), &actual)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)

			encoded, err := json.Marshal(actual)

			require.NoError(t, err)
			assert.JSONEq(t, tc.have, string(encoded))
			assert.Equal(t, string(encoded), actual.String())
		})
	}
}

func TestPointerUnmarshalJSONMalformed(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldFailLeadingZero", `["a",01]`},
		{"ShouldFailTrailingData", `["a"] ["b"]`},
		{"ShouldFailTrailingCloseBracket", `["a"]]`},
		{"ShouldFailTrailingCloseBrace", `["a"]}`},
		{"ShouldFailTruncated", `["a"`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual Pointer

			err := actual.UnmarshalJSON([]byte(tc.have))

			assert.ErrorIs(t, err, ErrInvalidComponent)
			assert.Nil(t, actual)
		})
	}
}

func TestNew(t *testing.T) {
	testCases := []struct {
		name     string
		have     []any
		expected Pointer
		err      error
	}{
		{"ShouldPassMixed", []any{"degrees", nil, "type"}, Pointer{Key("degrees"), Wildcard(), Key("type")}, nil},
		{"ShouldPassIntKinds", []any{"a", 1, int8(2), int16(3), int32(4), int64(5), uint(6), uint8(7), uint16(8), uint32(9), uint64(10)}, Pointer{Key("a"), Index(1), Index(2), Index(3), Index(4), Index(5), Index(6), Index(7), Index(8), Index(9), Index(10)}, nil},
		{"ShouldPassJSONNumber", []any{"a", json.Number("3")}, Pointer{Key("a"), Index(3)}, nil},
		{"ShouldFailEmpty", nil, nil, ErrEmptyPointer},
		{"ShouldFailNegative", []any{"a", -1}, nil, ErrInvalidComponent},
		{"ShouldFailJSONNumberFraction", []any{"a", json.Number("1.0")}, nil, ErrInvalidComponent},
		{"ShouldFailFloat", []any{"a", 1.0}, nil, ErrInvalidComponent},
		{"ShouldFailBool", []any{"a", true}, nil, ErrInvalidComponent},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := New(tc.have...)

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

func TestComponent(t *testing.T) {
	key, index, wildcard := Key("a"), Index(2), Wildcard()

	assert.True(t, key.IsKey())
	assert.False(t, key.IsIndex())
	assert.False(t, key.IsWildcard())
	assert.Equal(t, "a", key.KeyName())

	assert.True(t, index.IsIndex())
	assert.False(t, index.IsKey())
	assert.Equal(t, 2, index.IndexValue())

	assert.True(t, wildcard.IsWildcard())
	assert.False(t, wildcard.IsKey())
	assert.False(t, wildcard.IsIndex())

	assert.Panics(t, func() { Index(-1) })
}

func TestPointerValidate(t *testing.T) {
	assert.ErrorIs(t, Pointer{}.Validate(), ErrEmptyPointer)
	assert.ErrorIs(t, Pointer{Key("a"), {}}.Validate(), ErrInvalidComponent)
	assert.NoError(t, Pointer{Key("a"), Wildcard(), Index(0)}.Validate())

	_, err := json.Marshal(Pointer{})

	assert.ErrorIs(t, err, ErrEmptyPointer)
}
