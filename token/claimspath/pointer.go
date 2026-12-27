// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
)

type componentKind uint8

const (
	kindInvalid componentKind = iota
	kindKey
	kindIndex
	kindWildcard
)

// Component is one element of a claims path pointer: a key (JSON string), an index (non-negative JSON integer) or a
// wildcard (JSON null). The zero value is invalid.
type Component struct {
	kind  componentKind
	key   string
	index int
}

// Key returns a component selecting the named key of an object.
func Key(name string) Component {
	return Component{kind: kindKey, key: name}
}

// Index returns a component selecting the element at index i of an array. It panics if i is negative.
func Index(i int) Component {
	if i < 0 {
		panic("claimspath: negative index")
	}

	return Component{kind: kindIndex, index: i}
}

// Wildcard returns a component selecting every element of an array.
func Wildcard() Component {
	return Component{kind: kindWildcard}
}

// IsKey reports whether the component selects an object key.
func (c Component) IsKey() bool {
	return c.kind == kindKey
}

// IsIndex reports whether the component selects an array index.
func (c Component) IsIndex() bool {
	return c.kind == kindIndex
}

// IsWildcard reports whether the component selects every array element.
func (c Component) IsWildcard() bool {
	return c.kind == kindWildcard
}

// KeyName returns the key of a key component.
func (c Component) KeyName() string {
	return c.key
}

// IndexValue returns the index of an index component.
func (c Component) IndexValue() int {
	return c.index
}

// Pointer is a claims path pointer: a non-empty array of strings, nulls and non-negative integers. OpenID4VP 1.0
// Section 7.
type Pointer []Component

// New builds a pointer from strings, nil, Go integer values and [json.Number] values.
func New(components ...any) (Pointer, error) {
	pointer := make(Pointer, 0, len(components))

	for i, raw := range components {
		component, err := newComponent(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: component %d", err, i)
		}

		pointer = append(pointer, component)
	}

	if err := pointer.Validate(); err != nil {
		return nil, err
	}

	return pointer, nil
}

// Validate reports whether the pointer is non-empty and every component is valid. OpenID4VP 1.0 Section 7.
func (p Pointer) Validate() error {
	if len(p) == 0 {
		return ErrEmptyPointer
	}

	for i, component := range p {
		if component.kind == kindInvalid {
			return fmt.Errorf("%w: component %d", ErrInvalidComponent, i)
		}
	}

	return nil
}

// String returns the JSON form of the pointer, or an empty string when the pointer is invalid.
func (p Pointer) String() string {
	value, err := p.MarshalJSON()
	if err != nil {
		return ""
	}

	return string(value)
}

// MarshalJSON encodes the pointer as a JSON array.
func (p Pointer) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}

	values := make([]any, len(p))

	for i, component := range p {
		switch component.kind {
		case kindKey:
			values[i] = component.key
		case kindIndex:
			values[i] = component.index
		default:
			values[i] = nil
		}
	}

	return json.Marshal(values)
}

// UnmarshalJSON decodes a JSON array of strings, nulls and non-negative integer literals. Integers with a fraction or
// exponent are rejected. OpenID4VP 1.0 Section 7.1.1.
func (p *Pointer) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	var raw []any

	if err := decoder.Decode(&raw); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidComponent, err)
	}

	if decoder.More() {
		return fmt.Errorf("%w: trailing data", ErrInvalidComponent)
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrInvalidComponent)
	}

	if raw == nil {
		return fmt.Errorf("%w: not an array", ErrInvalidComponent)
	}

	pointer, err := New(raw...)
	if err != nil {
		return err
	}

	*p = pointer

	return nil
}

func newComponent(raw any) (Component, error) {
	switch value := raw.(type) {
	case nil:
		return Wildcard(), nil
	case string:
		return Key(value), nil
	case json.Number:
		// ASVS v5.0.0-1.4.2, v5.0.0-2.2.1: Integers from input are range checked. An index is a non-negative integer in
		// canonical form which fits an int.
		if !reNonNegativeInteger.MatchString(value.String()) {
			return Component{}, ErrInvalidComponent
		}

		index, err := strconv.ParseInt(value.String(), 10, 0)
		if err != nil {
			return Component{}, fmt.Errorf("%w: %w", ErrInvalidComponent, err)
		}

		return Index(int(index)), nil
	default:
		return newIntegerComponent(raw)
	}
}

func newIntegerComponent(raw any) (Component, error) {
	switch value := raw.(type) {
	case int:
		return newIndex(int64(value))
	case int8:
		return newIndex(int64(value))
	case int16:
		return newIndex(int64(value))
	case int32:
		return newIndex(int64(value))
	case int64:
		return newIndex(value)
	case uint:
		return newUnsignedIndex(uint64(value))
	case uint8:
		return newUnsignedIndex(uint64(value))
	case uint16:
		return newUnsignedIndex(uint64(value))
	case uint32:
		return newUnsignedIndex(uint64(value))
	case uint64:
		return newUnsignedIndex(value)
	default:
		return Component{}, ErrInvalidComponent
	}
}

func newIndex(value int64) (Component, error) {
	// ASVS v5.0.0-1.4.2: Integers from input are range checked. A negative index, or one which does not fit an int, is
	// refused.
	if value < 0 || value > math.MaxInt {
		return Component{}, ErrInvalidComponent
	}

	return Index(int(value)), nil
}

func newUnsignedIndex(value uint64) (Component, error) {
	// ASVS v5.0.0-1.4.2: Integers from input are range checked. An index which does not fit an int is refused.
	if value > math.MaxInt {
		return Component{}, ErrInvalidComponent
	}

	return Index(int(value)), nil
}
