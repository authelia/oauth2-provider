// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"

	. "authelia.com/provider/oauth2"
)

func TestRemoveNullClaims(t *testing.T) {
	var (
		pointer *string
		object  map[string]any
		list    []string
		raw     json.RawMessage
	)

	null, member := json.RawMessage("null"), json.RawMessage(`"null"`)
	emptyObject, emptyList := map[string]any{}, []string{}

	value := "value"

	testCases := []struct {
		name string
		have any
		keep bool
	}{
		{"ShouldRemoveNil", nil, false},
		{"ShouldRemoveNilPointer", pointer, false},
		{"ShouldRemoveNilMap", object, false},
		{"ShouldRemoveNilSlice", list, false},
		{"ShouldRemoveNilRawMessage", json.RawMessage(nil), false},
		{"ShouldRemoveNullRawMessage", json.RawMessage(" null\n"), false},
		{"ShouldRemovePointerToNilPointer", &pointer, false},
		{"ShouldRemovePointerToNilMap", &object, false},
		{"ShouldRemovePointerToNilSlice", &list, false},
		{"ShouldRemovePointerToNilRawMessage", &raw, false},
		{"ShouldRemovePointerToNullRawMessage", &null, false},
		{"ShouldKeepPointerToEmptyMap", &emptyObject, true},
		{"ShouldKeepPointerToEmptySlice", &emptyList, true},
		{"ShouldKeepPointerToRawMessage", &member, true},
		{"ShouldKeepPointerToNullWithinAnArray", &[]any{nil}, true},
		{"ShouldKeepString", "value", true},
		{"ShouldKeepEmptyString", "", true},
		{"ShouldKeepZero", 0, true},
		{"ShouldKeepFalse", false, true},
		{"ShouldKeepPointer", &value, true},
		{"ShouldKeepEmptyMap", map[string]any{}, true},
		{"ShouldKeepEmptySlice", []string{}, true},
		{"ShouldKeepRawMessage", json.RawMessage(`"null"`), true},
		{"ShouldKeepNullWithinAnObject", map[string]any{"member": nil}, true},
		{"ShouldKeepNullWithinAnArray", []any{nil}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"sub": "john", "claim": tc.have}

			RemoveNullClaims(claims)

			_, ok := claims["claim"]

			assert.Equal(t, tc.keep, ok)
			assert.Equal(t, "john", claims["sub"])
		})
	}

	t.Run("ShouldAcceptNilClaims", func(t *testing.T) {
		assert.NotPanics(t, func() { RemoveNullClaims(nil) })
	})
}
