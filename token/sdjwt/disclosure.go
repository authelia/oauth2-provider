// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/claimspath"
)

// Disclosure is a Disclosure of an object property or array element. RFC 9901 Section 4.2.
type Disclosure struct {
	// Encoded is the base64url-encoded Disclosure exactly as created or received; digests are computed over it.
	Encoded string

	// Digest is the digest of Encoded, set once the hash algorithm is known.
	Digest string

	// Salt is the salt.
	Salt string

	// Name is the claim name of an object property Disclosure.
	Name string

	// IsArrayElement is true for an array element Disclosure.
	IsArrayElement bool

	// Value is the claim value.
	Value any

	// Path is where verification inserted the value in the processed payload.
	Path claimspath.Pointer
}

// NewDisclosure creates a Disclosure for an object property, or for an array element when name is nil. RFC 9901
// Section 4.2.1 and Section 4.2.2.
func NewDisclosure(salt string, name *string, value any) (disclosure *Disclosure, err error) {
	if salt == "" {
		return nil, fmt.Errorf("%w: empty salt", ErrInvalidDisclosure)
	}

	elements := []any{salt}

	if name != nil {
		// ASVS v5.0.0-2.2.1: Input is validated. A claim cannot have a name which SD-JWT reserves for digests.
		if isReservedName(*name) {
			return nil, fmt.Errorf("%w: %q", ErrReservedClaimName, *name)
		}

		elements = append(elements, *name)
	}

	raw, err := marshalJSON(append(elements, value))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDisclosure, err)
	}

	if _, err = unmarshalJSON(raw); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDisclosure, err)
	}

	disclosure = &Disclosure{
		Encoded:        base64.RawURLEncoding.EncodeToString(raw),
		Salt:           salt,
		IsArrayElement: name == nil,
		Value:          value,
	}

	if name != nil {
		disclosure.Name = *name
	}

	return disclosure, nil
}

// DecodeDisclosure decodes a base64url-encoded Disclosure: a JSON array of salt, claim name and value, or of salt and
// value. RFC 9901 Section 4.2 and Section 7.1 step 3.c.
func DecodeDisclosure(encoded string) (disclosure *Disclosure, err error) {
	// ASVS v5.0.0-1.5.3: Input is parsed consistently. Only the canonical base64url encoding is accepted.
	if !isBase64URL(encoded) {
		return nil, fmt.Errorf("%w: not base64url", ErrInvalidDisclosure)
	}

	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDisclosure, err)
	}

	value, err := unmarshalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDisclosure, err)
	}

	elements, ok := value.([]any)
	// ASVS v5.0.0-15.3.5: Untrusted values have their type and structure checked. A disclosure is an array of two or
	// three elements.
	if !ok || (len(elements) != 2 && len(elements) != 3) {
		return nil, fmt.Errorf("%w: not an array of two or three elements", ErrInvalidDisclosure)
	}

	disclosure = &Disclosure{Encoded: encoded, Value: elements[len(elements)-1], IsArrayElement: len(elements) == 2}

	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The salt is a string.
	if disclosure.Salt, ok = elements[0].(string); !ok {
		return nil, fmt.Errorf("%w: salt is not a string", ErrInvalidDisclosure)
	}

	if !disclosure.IsArrayElement {
		// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The name of the claim is a string.
		if disclosure.Name, ok = elements[1].(string); !ok {
			return nil, fmt.Errorf("%w: claim name is not a string", ErrInvalidDisclosure)
		}
	}

	return disclosure, nil
}

func isReservedName(name string) bool {
	return name == ClaimSD || name == ArrayElementKey
}

func marshalJSON(value any) (raw []byte, err error) {
	var buf bytes.Buffer

	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)

	if err = encoder.Encode(value); err != nil {
		return nil, err
	}

	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func unmarshalJSON(raw []byte) (value any, err error) {
	// ASVS v5.0.0-1.5.3: JSON is parsed consistently. Repeated names and invalid UTF-8 are refused.
	if err = strictjson.UnmarshalUseNumber(raw, &value); err != nil {
		return nil, err
	}

	return value, nil
}
