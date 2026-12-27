// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"errors"
)

var (
	// ErrInvalidType is returned when a claim has an invalid type.
	ErrInvalidType = errors.New("invalid type for claim")
)

var errNoIssuer = errors.New("no issuer is configured")

// ErrInvalidSecurityEvent is returned for an event payload that is missing a required claim or has an invalid value.
var ErrInvalidSecurityEvent = errors.New("invalid security event")

// ErrInvalidSubjectIdentifier is returned for a subject identifier that is missing a required member.
var ErrInvalidSubjectIdentifier = errors.New("invalid subject identifier")

var (
	errJWERecipientNil       = errors.New("the JWE recipient key is nil")
	errJWERecipientAlgorithm = errors.New("the JWE recipient key has no 'alg'")
	errJWECompression        = errors.New("the JWE uses compression which is not supported")
	errJWEKeyIDMissing       = errors.New("the JWE has no 'kid'")
	errJWEPlaintextNotObject = errors.New("the JWE plaintext is not a JSON object")
)
