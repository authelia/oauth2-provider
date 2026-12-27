// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"bytes"
	"context"
	"encoding/base64"
)

// AuthorityMatcher matches a credential against the values of one trusted_authorities type. OpenID4VP 1.0 Section
// 6.1.1.
type AuthorityMatcher interface {
	MatchAuthority(ctx context.Context, values []string, credential *Credential) (matched bool, err error)
}

// akiMatcher is the built-in matcher of the "aki" type. OpenID4VP 1.0 Section 6.1.1.1, HAIP 1.0 Section 5.
type akiMatcher struct{}

// MatchAuthority reports whether a value, base64url-decoded, equals the AuthorityKeyIdentifier of a certificate in the
// credential's chain. A certificate without an AuthorityKeyIdentifier never matches. OpenID4VP 1.0 Section 6.1.1.1.
func (m *akiMatcher) MatchAuthority(_ context.Context, values []string, credential *Credential) (matched bool, err error) {
	if credential == nil {
		return false, nil
	}

	for _, value := range values {
		identifier, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(identifier) == 0 {
			continue
		}

		for _, certificate := range credential.Certificates {
			if certificate == nil || len(certificate.AuthorityKeyId) == 0 {
				continue
			}

			// ASVS v5.0.0-9.1.3: key material must come from a trusted source, so the validated chain must have the key
			// identifier which was asked for.
			if bytes.Equal(identifier, certificate.AuthorityKeyId) {
				return true, nil
			}
		}
	}

	return false, nil
}
