// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import "errors"

// The ValidationError is an error implementation from Parse if token is not valid.
type ValidationError struct {
	Inner  error  // stores the error returned by external dependencies, i.e.: KeyFunc.
	Errors uint32 // bitfield.  see ValidationError... constants.
	text   string // errors that do not have a valid error just have text.
}

// Error implements the error interface.
func (e ValidationError) Error() string {
	switch {
	case e.Inner != nil:
		return e.Inner.Error()
	case len(e.text) != 0:
		return e.text
	default:
		return "token is invalid"
	}
}

func (e *ValidationError) valid() bool {
	return e.Errors == 0
}

// Has reports whether any of the bits in verr are set in Errors.
func (e *ValidationError) Has(verr uint32) bool {
	return (e.Errors & verr) != 0
}

// IsExactly reports whether Errors is equal to verr, meaning no other validation error bits are set.
func (e *ValidationError) IsExactly(verr uint32) bool {
	return e.Errors == verr
}

func (e *ValidationError) add(text string, flag uint32) {
	e.Inner = errors.New(text)
	e.Errors |= flag
}

func (e *ValidationError) result() error {
	if e.valid() {
		return nil
	}

	return e
}
