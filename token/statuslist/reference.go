// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
)

// Reference is the status_list member of the status claim of a Referenced Token. Section 6.2.
type Reference struct {
	// URI identifies the Status List Token.
	URI string

	// Index is the index of the Referenced Token in the Status List.
	Index uint64
}

// ParseReference parses the status_list member of a status claim. It returns nil and no error when the claim has no
// status_list member. Numbers may be [json.Number], as decoded with UseNumber, float64 up to 2^53, or Go integers.
// Section 6.2.
func ParseReference(status map[string]any) (reference *Reference, err error) {
	raw, ok := status[claimStatusList]
	if !ok {
		return nil, nil
	}

	object, ok := raw.(map[string]any)
	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The reference is an object.
	if !ok {
		return nil, fmt.Errorf("%w: status_list is not an object", ErrInvalidReference)
	}

	reference = &Reference{}

	// ASVS v5.0.0-1.4.2, v5.0.0-15.3.5: Untrusted numbers have their type and range checked. The index is an integer
	// which is not negative.
	if reference.Index, ok = nonNegativeInteger(object[claimIndex]); !ok {
		return nil, fmt.Errorf("%w: idx is not a non-negative integer", ErrInvalidReference)
	}

	uri, ok := object[claimURI].(string)
	// ASVS v5.0.0-2.2.1: Input is validated against its expected structure. The location of the list is an absolute
	// URI.
	if !ok || !isAbsoluteURI(uri) {
		return nil, fmt.Errorf("%w: uri is not a URI", ErrInvalidReference)
	}

	reference.URI = uri

	return reference, nil
}

// Claim returns the status claim value that carries the reference. Section 6.2.
func (r *Reference) Claim() (status map[string]any) {
	return map[string]any{claimStatusList: map[string]any{claimIndex: r.Index, claimURI: r.URI}}
}

// nonNegativeInteger returns the value of a JSON integer without fraction or exponent. RFC 8259 Section 6.
func nonNegativeInteger(raw any) (value uint64, ok bool) {
	switch v := raw.(type) {
	case json.Number:
		parsed, err := strconv.ParseUint(string(v), 10, 64)
		// ASVS v5.0.0-1.4.2: Integer overflow is prevented. A number out of the range of a uint64, or with leading
		// zeros, is refused.
		if err != nil || (len(v) > 1 && v[0] == '0') {
			return 0, false
		}

		return parsed, true
	case float64:
		// ASVS v5.0.0-1.4.2: Integer overflow is prevented. A float which is negative, fractional or not exact is
		// refused.
		if v < 0 || v > maxExactFloat || v != math.Trunc(v) {
			return 0, false
		}

		return uint64(v), true
	default:
		return goInteger(raw)
	}
}

// goInteger returns the value of a non-negative Go integer.
func goInteger(raw any) (value uint64, ok bool) {
	switch v := raw.(type) {
	case uint64:
		return v, true
	case uint:
		return uint64(v), true
	case uint32:
		return uint64(v), true
	case uint16:
		return uint64(v), true
	case uint8:
		return uint64(v), true
	case int:
		return signedNonNegative(int64(v))
	case int64:
		return signedNonNegative(v)
	case int32:
		return signedNonNegative(int64(v))
	case int16:
		return signedNonNegative(int64(v))
	case int8:
		return signedNonNegative(int64(v))
	default:
		return 0, false
	}
}

// signedNonNegative returns value as an unsigned integer when it is not negative.
func signedNonNegative(value int64) (unsigned uint64, ok bool) {
	if value < 0 {
		return 0, false
	}

	return uint64(value), true
}

// isAbsoluteURI reports whether value is a URI with a scheme. RFC 3986 Section 3.
func isAbsoluteURI(value string) bool {
	if value == "" {
		return false
	}

	parsed, err := url.Parse(value)

	return err == nil && parsed.IsAbs()
}
