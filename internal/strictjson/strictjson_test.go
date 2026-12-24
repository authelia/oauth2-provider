// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package strictjson

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnmarshalUseNumber(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected any
	}{
		{"ShouldPreserveInteger", `9007199254740993`, json.Number("9007199254740993")},
		{"ShouldPreserveLiteral", `1.0`, json.Number("1.0")},
		{"ShouldPreserveNested", `{"a":[1e2,{"b":-0}]}`, map[string]any{"a": []any{json.Number("1e2"), map[string]any{"b": json.Number("-0")}}}},
		{"ShouldDecodeOtherKinds", `["1",true,null,{}]`, []any{"1", true, nil, map[string]any{}}},
		{"ShouldDecodeNull", `null`, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual any

			require.NoError(t, UnmarshalUseNumber([]byte(tc.have), &actual))

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestUnmarshalUseNumberMap(t *testing.T) {
	var actual map[string]any

	require.NoError(t, UnmarshalUseNumber([]byte(`{"a":1,"A":"x"}`), &actual))

	assert.Equal(t, map[string]any{"a": json.Number("1"), "A": "x"}, actual)
}

func TestUnmarshalUseNumberErrors(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldRejectRepeatedMember", `{"a":1,"a":2}`},
		{"ShouldRejectRepeatedNestedMember", `{"a":[{"b":1,"b":2}]}`},
		{"ShouldRejectInvalidUTF8", "{\"a\":\"\xff\"}"},
		{"ShouldRejectTrailingData", `{} {}`},
		{"ShouldRejectEmpty", ``},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual any

			assert.Error(t, UnmarshalUseNumber([]byte(tc.have), &actual))
		})
	}
}

func TestUnmarshalIntOrFloat(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected any
	}{
		{"ShouldDecodeInteger", `1767225600`, int64(1767225600)},
		{"ShouldPreserveLargeInteger", `9007199254740993`, int64(9007199254740993)},
		{"ShouldDecodeNegativeZero", `-0`, int64(0)},
		{"ShouldDecodeWholeFraction", `1.0`, int64(1)},
		{"ShouldDecodeWholeExponent", `1e3`, int64(1000)},
		{"ShouldDecodeFraction", `1.5`, 1.5},
		{"ShouldDecodeMaximum", `9223372036854775807`, int64(math.MaxInt64)},
		{"ShouldDecodeAboveMaximum", `9223372036854775808`, float64(1 << 63)},
		{"ShouldDecodeMinimum", `-9223372036854775808`, int64(math.MinInt64)},
		{"ShouldDecodeMinimumFraction", `-9223372036854775808.0`, int64(math.MinInt64)},
		{"ShouldDecodeBelowMinimum", `-9223372036854775809`, float64(math.MinInt64)},
		{"ShouldDecodeRoundedToMinimum", `-9223372036854775700e00`, float64(math.MinInt64)},
		{"ShouldDecodeNested", `{"a":[1e2,{"b":0.5}]}`, map[string]any{"a": []any{int64(100), map[string]any{"b": 0.5}}}},
		{"ShouldDecodeOtherKinds", `["1",true,null,{}]`, []any{"1", true, nil, map[string]any{}}},
		{"ShouldDecodeNull", `null`, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual any

			require.NoError(t, UnmarshalIntOrFloat([]byte(tc.have), &actual))

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestUnmarshalIntOrFloatErrors(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldRejectOutOfRange", `{"a":1e400}`},
		{"ShouldRejectRepeatedMember", `{"a":1,"a":2}`},
		{"ShouldRejectRepeatedNestedMember", `{"a":[{"b":1,"b":2}]}`},
		{"ShouldRejectInvalidUTF8", "{\"a\":\"\xff\"}"},
		{"ShouldRejectUnpairedSurrogate", `{"a":"\ud800"}`},
		{"ShouldRejectTrailingData", `{} {}`},
		{"ShouldRejectEmpty", ``},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual any

			assert.Error(t, UnmarshalIntOrFloat([]byte(tc.have), &actual))
		})
	}
}
