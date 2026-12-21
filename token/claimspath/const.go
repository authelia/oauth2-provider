// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"errors"
	"regexp"
)

const (
	kindInvalid componentKind = iota
	kindKey
	kindIndex
	kindWildcard
)

var (
	// ErrEmptyPointer is returned when a claims path pointer has no components. OpenID4VP 1.0 Section 7.
	ErrEmptyPointer = errors.New("claims path pointer must not be empty")

	// ErrInvalidComponent is returned when a component is not a string, null or non-negative integer. OpenID4VP 1.0
	// Section 7.1.1.
	ErrInvalidComponent = errors.New("claims path pointer component must be a string, null or non-negative integer")

	// ErrNotObject is returned when a string component is applied to a selected element that is not an object.
	// OpenID4VP 1.0 Section 7.1.1.
	ErrNotObject = errors.New("claims path pointer selected an element that is not an object")

	// ErrNotArray is returned when a null or integer component is applied to a selected element that is not an
	// array. OpenID4VP 1.0 Section 7.1.1.
	ErrNotArray = errors.New("claims path pointer selected an element that is not an array")

	// ErrNoSelection is returned when processing ends with an empty selection. OpenID4VP 1.0 Section 7.1.1.
	ErrNoSelection = errors.New("claims path pointer selected no elements")
)

var reNonNegativeInteger = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
