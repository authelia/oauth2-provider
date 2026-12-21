// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseReference(t *testing.T) {
	testCases := []struct {
		name     string
		status   string
		expected *Reference
		err      error
	}{
		{"ShouldParse", `{"status_list":{"idx":0,"uri":"https://example.com/statuslists/1"}}`, &Reference{URI: testURI, Index: 0}, nil},
		{"ShouldParseLargeIndex", `{"status_list":{"idx":9007199254740993,"uri":"https://example.com/statuslists/1"}}`, &Reference{URI: testURI, Index: 9007199254740993}, nil},
		{"ShouldIgnoreOtherMembers", `{"status_list":{"idx":7,"uri":"https://example.com/statuslists/1","x":1},"other":{}}`, &Reference{URI: testURI, Index: 7}, nil},
		{"ShouldReturnNilWithoutStatusList", `{"other":{"idx":0}}`, nil, nil},
		{"ShouldReturnNilForEmptyStatus", `{}`, nil, nil},
		{"ShouldRejectNegativeIndex", `{"status_list":{"idx":-1,"uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectFractionalIndex", `{"status_list":{"idx":1.5,"uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectExponentIndex", `{"status_list":{"idx":1e3,"uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectStringIndex", `{"status_list":{"idx":"1","uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectNullIndex", `{"status_list":{"idx":null,"uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectOverflowIndex", `{"status_list":{"idx":18446744073709551616,"uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectMissingIndex", `{"status_list":{"uri":"https://example.com/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectMissingURI", `{"status_list":{"idx":0}}`, nil, ErrInvalidReference},
		{"ShouldRejectEmptyURI", `{"status_list":{"idx":0,"uri":""}}`, nil, ErrInvalidReference},
		{"ShouldRejectRelativeURI", `{"status_list":{"idx":0,"uri":"/statuslists/1"}}`, nil, ErrInvalidReference},
		{"ShouldRejectMalformedURI", `{"status_list":{"idx":0,"uri":"https://exa mple.com/%zz"}}`, nil, ErrInvalidReference},
		{"ShouldRejectNumberURI", `{"status_list":{"idx":0,"uri":1}}`, nil, ErrInvalidReference},
		{"ShouldRejectStatusListString", `{"status_list":"https://example.com/statuslists/1"}`, nil, ErrInvalidReference},
		{"ShouldRejectStatusListArray", `{"status_list":[]}`, nil, ErrInvalidReference},
		{"ShouldRejectStatusListNull", `{"status_list":null}`, nil, ErrInvalidReference},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			decoder := json.NewDecoder(strings.NewReader(tc.status))
			decoder.UseNumber()

			status := map[string]any{}
			require.NoError(t, decoder.Decode(&status))

			reference, err := ParseReference(status)
			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, reference)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, reference)

			plain := map[string]any{}
			require.NoError(t, json.Unmarshal([]byte(tc.status), &plain))

			if tc.expected == nil || tc.expected.Index < 1<<53 {
				fromFloat, err := ParseReference(plain)
				require.NoError(t, err)
				assert.Equal(t, tc.expected, fromFloat)
			}
		})
	}
}

func TestParseReference_Values(t *testing.T) {
	testCases := []struct {
		name     string
		idx      any
		expected uint64
		ok       bool
	}{
		{"ShouldAcceptJSONNumber", json.Number("9007199254740993"), 9007199254740993, true},
		{"ShouldAcceptUint64", uint64(1 << 60), 1 << 60, true},
		{"ShouldAcceptInt", 42, 42, true},
		{"ShouldAcceptInt64", int64(42), 42, true},
		{"ShouldAcceptFloat", float64(42), 42, true},
		{"ShouldRejectNegativeInt", -1, 0, false},
		{"ShouldRejectNegativeInt64", int64(-1), 0, false},
		{"ShouldAcceptUint32", uint32(7), 7, true},
		{"ShouldAcceptUint16", uint16(7), 7, true},
		{"ShouldAcceptUint8", uint8(7), 7, true},
		{"ShouldAcceptInt32", int32(7), 7, true},
		{"ShouldAcceptInt16", int16(7), 7, true},
		{"ShouldAcceptInt8", int8(7), 7, true},
		{"ShouldRejectNegativeInt32", int32(-1), 0, false},
		{"ShouldRejectNegativeInt16", int16(-1), 0, false},
		{"ShouldRejectNegativeInt8", int8(-1), 0, false},
		{"ShouldRejectFloatBeyondExact", float64(1 << 54), 0, false},
		{"ShouldRejectNegativeFloat", float64(-1), 0, false},
		{"ShouldRejectNegativeZeroNumber", json.Number("-0"), 0, false},
		{"ShouldRejectSignedNumber", json.Number("+1"), 0, false},
		{"ShouldRejectBool", true, 0, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reference, err := ParseReference(map[string]any{"status_list": map[string]any{"idx": tc.idx, "uri": testURI}})
			if !tc.ok {
				assert.ErrorIs(t, err, ErrInvalidReference)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, reference.Index)
		})
	}
}

func TestReference_Claim(t *testing.T) {
	reference := &Reference{URI: testURI, Index: 9007199254740993}

	claim := reference.Claim()
	assert.Equal(t, map[string]any{"status_list": map[string]any{"idx": uint64(9007199254740993), "uri": testURI}}, claim)

	parsed, err := ParseReference(claim)
	require.NoError(t, err)
	assert.Equal(t, reference, parsed)

	raw, err := json.Marshal(claim)
	require.NoError(t, err)
	assert.JSONEq(t, `{"status_list":{"idx":9007199254740993,"uri":"https://example.com/statuslists/1"}}`, string(raw))

	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()

	decoded := map[string]any{}
	require.NoError(t, decoder.Decode(&decoded))

	parsed, err = ParseReference(decoded)
	require.NoError(t, err)
	assert.Equal(t, reference, parsed)
}
