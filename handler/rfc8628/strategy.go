// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"

	"authelia.com/provider/oauth2"
)

// CodeStrategy is the combined device code and user code strategy.
type CodeStrategy interface {
	DeviceCodeStrategy
	UserCodeStrategy
}

// DeviceCodeStrategy generates and validates RFC 8628 device codes.
type DeviceCodeStrategy interface {
	// RFC8628DeviceCodeSignature returns the signature of the device code.
	RFC8628DeviceCodeSignature(ctx context.Context, code string) (signature string, err error)
	// GenerateRFC8628DeviceCode generates a device code (RFC 8628 Section 3.2) and returns it with its signature.
	GenerateRFC8628DeviceCode(ctx context.Context) (code string, signature string, err error)
	// ValidateRFC8628DeviceCode validates the device code issued for the request, and returns an error when it is not
	// valid or has expired.
	ValidateRFC8628DeviceCode(ctx context.Context, r oauth2.Requester, code string) (err error)
}

// UserCodeStrategy generates and validates RFC 8628 user codes.
type UserCodeStrategy interface {
	// RFC8628UserCodeSignature returns the signature of the user code.
	RFC8628UserCodeSignature(ctx context.Context, code string) (signature string, err error)
	// GenerateRFC8628UserCode generates a user code (RFC 8628 Section 3.2) and returns it with its signature.
	GenerateRFC8628UserCode(ctx context.Context) (code string, signature string, err error)
	// ValidateRFC8628UserCode validates the user code issued for the request, and returns an error when it is not valid or
	// has expired.
	ValidateRFC8628UserCode(ctx context.Context, r oauth2.Requester, code string) (err error)
}

// UserCodeFallbackStrategy is an optional extension of UserCodeStrategy for a strategy which also accepts the user
// codes another strategy issued, such as during the transition from one to the other. The handlers look a user code up
// by the signature of RFC8628UserCodeSignature and then by each of these, and do not issue a user code which is pending
// under any of them.
type UserCodeFallbackStrategy interface {
	// RFC8628UserCodeFallbackSignatures returns the signatures the user code may be stored under other than the one
	// RFC8628UserCodeSignature returns.
	RFC8628UserCodeFallbackSignatures(ctx context.Context, code string) (signatures []string, err error)
}

// userCodeFallbackSignatures returns the fallback signatures of the user code when the strategy has any.
func userCodeFallbackSignatures(ctx context.Context, strategy any, code string) (signatures []string, err error) {
	fallback, ok := strategy.(UserCodeFallbackStrategy)
	if !ok {
		return nil, nil
	}

	return fallback.RFC8628UserCodeFallbackSignatures(ctx, code)
}
