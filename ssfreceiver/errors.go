// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"strconv"
	"strings"
	"time"
)

// SetError is a SET delivery error reported to the Transmitter.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2.3
type SetError struct {
	// Code is the 'err' value.
	Code string

	// Description is the 'description' value. It must not contain token content.
	Description string
}

// Error implements error.
func (e *SetError) Error() string {
	switch {
	case e == nil:
		return ""
	case e.Description == "":
		return e.Code
	default:
		return e.Code + ": " + e.Description
	}
}

// TransmitterError is a response of a Transmitter to a stream management or poll request with a status code that is
// not the expected one. It matches the error of its status code with [errors.Is], such as ErrStreamNotFound, and never
// has the response body or the authorization of the request.
type TransmitterError struct {
	// Status is the status code of the response.
	Status int

	// RetryAfter is the delay the 'Retry-After' header asks for, at most 5 minutes, and zero without one.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3
	RetryAfter time.Duration

	// held is the time from the sending of the request to the response.
	held time.Duration

	sentinel error
}

// Error implements error.
func (e *TransmitterError) Error() string {
	return "ssfreceiver: the transmitter responded with the status code " + strconv.Itoa(e.Status)
}

// Unwrap returns the error of the status code, or nil when it has none.
func (e *TransmitterError) Unwrap() error {
	return e.sentinel
}

// wrapError returns an error with the text followed by the text of the cause without its package prefix, so the
// whole has the prefix once. It matches the cause and each of the sentinels.
func wrapError(text string, cause error, sentinels ...error) error {
	return &wrappedError{text: text + ": " + strings.TrimPrefix(cause.Error(), "ssfreceiver: "), errs: append(sentinels, cause)}
}

type wrappedError struct {
	text string
	errs []error
}

// Error implements error.
func (e *wrappedError) Error() string {
	return e.text
}

// Unwrap returns the sentinels and the cause.
func (e *wrappedError) Unwrap() []error {
	return e.errs
}
