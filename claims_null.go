// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"encoding/json"
	"reflect"
)

// RemoveNullClaims deletes every claim whose value is encoded as the JSON null: a nil value, a nil pointer, map or
// slice, a [json.RawMessage] which is null, and a pointer to any of these. Only the claims themselves are checked, so a
// null within the value of a claim, such as a member of an object or an element of an array, is kept. An empty string is
// not null and is kept.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
func RemoveNullClaims(claims map[string]any) {
	for name, value := range claims {
		if isNullClaim(value) {
			delete(claims, name)
		}
	}
}

func isNullClaim(value any) (null bool) {
	if value == nil {
		return true
	}

	if raw, ok := value.(json.RawMessage); ok {
		return raw == nil || isNullJSON(raw)
	}

	switch v := reflect.ValueOf(value); v.Kind() {
	case reflect.Map, reflect.Slice:
		return v.IsNil()
	case reflect.Pointer:
		if v.IsNil() {
			return true
		}

		// The encoder decides what the pointer is encoded as, as it follows the pointer and the value may be a
		// [json.Marshaler]. A value which can't be encoded is kept so that encoding the claims returns the error.
		data, err := json.Marshal(value)

		return err == nil && isNullJSON(data)
	default:
		return false
	}
}

func isNullJSON(data []byte) (null bool) {
	return bytes.Equal(bytes.TrimSpace(data), []byte("null"))
}
