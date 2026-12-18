// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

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
		if isReservedName(*name) {
			return nil, fmt.Errorf("%w: %q", ErrReservedClaimName, *name)
		}

		elements = append(elements, *name)
	}

	raw, err := marshalJSON(append(elements, value))
	if err != nil {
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
	if !ok || (len(elements) != 2 && len(elements) != 3) {
		return nil, fmt.Errorf("%w: not an array of two or three elements", ErrInvalidDisclosure)
	}

	disclosure = &Disclosure{Encoded: encoded, Value: elements[len(elements)-1], IsArrayElement: len(elements) == 2}

	if disclosure.Salt, ok = elements[0].(string); !ok {
		return nil, fmt.Errorf("%w: salt is not a string", ErrInvalidDisclosure)
	}

	if !disclosure.IsArrayElement {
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
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err = decoder.Decode(&value); err != nil {
		return nil, err
	}

	if err = decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("trailing data")
	}

	return value, nil
}
