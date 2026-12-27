// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"slices"

	"authelia.com/provider/oauth2"
)

type tokenRole int

const (
	tokenRoleSubject tokenRole = iota
	tokenRoleActor
)

func (r tokenRole) hint() string {
	switch r {
	case tokenRoleActor:
		return "an actor token"
	default:
		return "a subject token"
	}
}

func clientAllowedIssuers(client oauth2.Client, role tokenRole) []string {
	c, ok := client.(Client)
	if !ok {
		return nil
	}

	switch role {
	case tokenRoleActor:
		return c.GetSupportedActorTokenIssuers()
	default:
		return c.GetSupportedSubjectTokenIssuers()
	}
}

// ValidateIssuer enforces issuer trust for a JWT-typed token in token exchange:
//   - If the client publishes a non-empty issuer allow-list for this role, the JWT's
//     'iss' MUST be in that list.
//   - Otherwise, fall back to fallbackIssuer (typically JWTValidationConfig.Issuer or
//     the AS's own issuer). An empty fallback accepts no issuer.
//
// Returns the issuer that was matched (for diagnostics) and true on success.
func ValidateIssuer(iss, fallbackIssuer string, allowed []string) (matched string, ok bool) {
	if len(allowed) > 0 {
		// ASVS v5.0.0-9.1.3: Keys are from trusted sources. The issuer must be one the client is permitted to use.
		if slices.Contains(allowed, iss) {
			return iss, true
		}

		return "", false
	}

	// ASVS v5.0.0-9.1.3: Keys are from trusted sources. The issuer must be the one configured, and none is trusted when
	// it is empty.
	if fallbackIssuer != "" && fallbackIssuer == iss {
		return fallbackIssuer, true
	}

	return "", false
}
