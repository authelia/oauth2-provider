// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Error is an error response of a federation endpoint.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
type Error struct {
	// Code is the value of 'error'.
	Code string

	// Description is the value of 'error_description'.
	Description string

	// Status is the HTTP response status code.
	Status int

	cause error
}

// The error codes and their HTTP response status codes.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
var (
	// ErrInvalidRequest is the 'invalid_request' error.
	ErrInvalidRequest = &Error{
		Code:        "invalid_request",
		Description: "The request is incomplete or does not comply with current specifications.",
		Status:      http.StatusBadRequest,
	}

	// ErrInvalidClient is the 'invalid_client' error. Its status code is 400 and not the 401 which Section 8.9 says
	// it SHOULD be: a 401 response requires a 'WWW-Authenticate' challenge, and a client assertion in the request
	// body has none.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2
	// See: https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2
	ErrInvalidClient = &Error{
		Code:        "invalid_client",
		Description: "The Client cannot be authorized or is not a valid participant of the federation.",
		Status:      http.StatusBadRequest,
	}

	// ErrInvalidIssuer is the 'invalid_issuer' error.
	ErrInvalidIssuer = &Error{
		Code:        "invalid_issuer",
		Description: "The endpoint cannot serve the requested issuer.",
		Status:      http.StatusNotFound,
	}

	// ErrInvalidSubject is the 'invalid_subject' error.
	ErrInvalidSubject = &Error{
		Code:        "invalid_subject",
		Description: "The endpoint cannot serve the requested subject.",
		Status:      http.StatusNotFound,
	}

	// ErrInvalidTrustAnchor is the 'invalid_trust_anchor' error.
	ErrInvalidTrustAnchor = &Error{
		Code:        "invalid_trust_anchor",
		Description: "The Trust Anchor cannot be found or used.",
		Status:      http.StatusNotFound,
	}

	// ErrInvalidTrustChain is the 'invalid_trust_chain' error.
	ErrInvalidTrustChain = &Error{
		Code:        "invalid_trust_chain",
		Description: "The Trust Chain cannot be validated.",
		Status:      http.StatusBadRequest,
	}

	// ErrInvalidMetadata is the 'invalid_metadata' error.
	ErrInvalidMetadata = &Error{
		Code:        "invalid_metadata",
		Description: "Metadata or Metadata Policy values are invalid or conflict.",
		Status:      http.StatusBadRequest,
	}

	// ErrNotFound is the 'not_found' error.
	ErrNotFound = &Error{
		Code:        "not_found",
		Description: "The requested Entity Identifier cannot be found.",
		Status:      http.StatusNotFound,
	}

	// ErrUnsupportedParameter is the 'unsupported_parameter' error.
	ErrUnsupportedParameter = &Error{
		Code:        "unsupported_parameter",
		Description: "The server does not support the requested parameter.",
		Status:      http.StatusBadRequest,
	}

	// ErrServerError is the 'server_error' error.
	ErrServerError = &Error{
		Code:        "server_error",
		Description: "The server encountered an unexpected condition that prevented it from fulfilling the request.",
		Status:      http.StatusInternalServerError,
	}

	// ErrTemporarilyUnavailable is the 'temporarily_unavailable' error.
	ErrTemporarilyUnavailable = &Error{
		Code:        "temporarily_unavailable",
		Description: "The server hosting the federation endpoint is currently unable to handle the request due to temporary overloading or maintenance.",
		Status:      http.StatusServiceUnavailable,
	}
)

// Error returns the code, the description and the cause.
func (e *Error) Error() (message string) {
	if e == nil {
		return ""
	}

	message = e.Code

	if e.Description != "" {
		message += ": " + e.Description
	}

	if e.cause != nil {
		message += ": " + e.cause.Error()
	}

	return message
}

// Is reports whether the target is an *Error with the same Code.
func (e *Error) Is(target error) (is bool) {
	t, ok := target.(*Error)

	return ok && e != nil && t != nil && e.Code == t.Code
}

// Unwrap returns the cause.
func (e *Error) Unwrap() (cause error) {
	if e == nil {
		return nil
	}

	return e.cause
}

// WithDescription returns a copy of the Error with the formatted description. A nil Error returns nil.
func (e *Error) WithDescription(format string, args ...any) (described *Error) {
	if e == nil {
		return nil
	}

	c := *e

	c.Description = fmt.Sprintf(format, args...)

	return &c
}

// WithCause returns a copy of the Error which wraps the cause. The cause is not written by WriteError. A nil Error
// returns nil.
func (e *Error) WithCause(err error) (caused *Error) {
	if e == nil {
		return nil
	}

	c := *e

	c.cause = err

	return &c
}

// WriteError writes the error as a JSON object with the content type application/json, the members 'error' and
// 'error_description' and the status of the Error. An error which is not an *Error, and an Error without a status, is
// written as ErrServerError. An Error without a description is written with a fixed one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func WriteError(rw http.ResponseWriter, err error) {
	// ASVS v5.0.0-16.5.1: A generic message is returned for an unexpected error. An error without a code of its own is
	// written as 'server_error', and the cause of an Error is never written.
	e, ok := errors.AsType[*Error](err)
	if !ok || e == nil || e.Status == 0 {
		e = ErrServerError
	}

	description := e.Description

	if description == "" {
		description = "The request could not be processed."
	}

	// ASVS v5.0.0-1.2.3: Output is encoded when JSON is built. The code and the description are encoded and cannot
	// change the structure of the response.
	body, _ := json.Marshal(struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}{e.Code, description})

	// ASVS v5.0.0-4.1.1: A response has the Content-Type of its content. The error is JSON, whose encoding is always
	// UTF-8.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(e.Status)

	_, _ = rw.Write(body)
}

var errConstraintName = errors.New("federation: a name is not a host name or a host name with one leading period")

var errNoUsableKey = errors.New("federation: the JWK Set has no key which is usable")

var errNullParameter = errors.New("a metadata parameter is null")

var errNullOutput = errors.New("federation: the metadata policy operator output a metadata parameter which is null")

var (
	errNotValue    = errors.New("a value is not a JSON value")
	errNotNumber   = errors.New("a number is not a JSON number")
	errNumberRange = errors.New("a number has an exponent which is not within the range of the numbers which are compared")
)

var errNumericDateRange = errors.New("federation: the number is not within the range of a time")

// ErrTrustMarkExpired is the cause of the error of VerifyTrustMark for a Trust Mark whose signature and Claims are
// valid and whose 'exp' Claim is in the past, for which a Trust Mark status endpoint answers 'expired'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
var ErrTrustMarkExpired = errors.New("federation: the Trust Mark is expired")
