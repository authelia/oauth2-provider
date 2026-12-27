// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/openid4vp/dcql"
)

// FederationAuthorityMatcher matches the openid_federation Trusted Authorities Query type; register it in
// Config.Authorities under dcql.AuthorityTypeOpenIDFederation. OpenID4VP 1.0 Section 6.1.1.3.
//
// A credential matches when its iss is an Entity Identifier, Chains resolves a Trust Chain for it at the time of Clock
// in which a value is the issuer or the subject of an Entity Statement, and the Resolved Metadata of that chain
// publishes the key which verified the credential in the jwks parameter of one of EntityTypes. The key check binds
// iss, which no key mechanism authenticates, to the federation. OpenID Federation for Wallet Architectures 1.0
// Section 8.7.
//
// Only jwks by value is read; signed_jwks_uri and jwks_uri are not fetched. A value which is not an Entity Identifier
// is skipped. A failure to resolve because the federation is unavailable is returned as an error, which discards the
// presentation; any other failure to resolve is no match. The iss of a presented credential chooses the subject which
// is resolved, so the application should limit the rate of presentations whose subject fails to resolve, as
// federation.ChainResolver.ResolveAll requires of its caller.
type FederationAuthorityMatcher struct {
	// Chains resolves the Trust Chains of the iss of the credential. Required.
	Chains *federation.ChainResolver

	// EntityTypes are the Entity Types whose jwks may publish the key of the credential, such as
	// federation.EntityTypeOpenIDCredentialIssuer. None matches nothing.
	EntityTypes []string

	// Clock is the clock of the resolution; nil uses the system clock. It is independent of the Config.Clock of the
	// Verifier, so set it to the same provider.
	Clock clock.Provider
}

// MatchAuthority implements dcql.AuthorityMatcher.
func (m *FederationAuthorityMatcher) MatchAuthority(ctx context.Context, values []string, credential *dcql.Credential) (matched bool, err error) {
	if m.Chains == nil {
		return false, fmt.Errorf("%w: the federation authority matcher has no chain resolver", ErrInvalidConfig)
	}

	if credential == nil || credential.IssuerKey == nil || !federation.IsEntityIdentifier(credential.Issuer) {
		return false, nil
	}

	values = slices.DeleteFunc(slices.Clone(values), func(value string) bool { return !federation.IsEntityIdentifier(value) })

	if len(values) == 0 || len(m.EntityTypes) == 0 {
		return false, nil
	}

	thumbprint, err := keyThumbprint(credential.IssuerKey)
	if err != nil {
		return false, nil
	}

	now := clock.GetClock(ctx, m.Clock)

	chains, err := m.Chains.ResolveAll(ctx, credential.Issuer, federation.WithClock(now))
	// ASVS v5.0.0-9.1.3: trust must come from a pre-configured source, so the issuer must have a Trust Chain to a
	// configured Trust Anchor.
	if err != nil {
		return false, transientResolveError(err)
	}

	// OpenID4VP 1.0 Section 6.1.1.3, OpenID Federation for Wallet Architectures 1.0 Section 8.7.
	for _, chain := range chains {
		if chainNamesAny(chain, values) && publishesKey(chain, m.EntityTypes, thumbprint, &federation.Options{Clock: now}) {
			// ASVS v5.0.0-9.1.3: key material must come from a trusted source, so the validated metadata must publish
			// the key which verified the credential.
			return true, nil
		}
	}

	return false, nil
}

func transientResolveError(err error) error {
	switch {
	case errors.Is(err, federation.ErrTemporarilyUnavailable), errors.Is(err, federation.ErrServerError),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return nil
	}
}

func chainNamesAny(chain *federation.TrustChain, values []string) bool {
	for _, statement := range chain.Statements {
		if slices.Contains(values, statement.Issuer) || slices.Contains(values, statement.Subject) {
			return true
		}
	}

	return false
}

func publishesKey(chain *federation.TrustChain, entityTypes []string, thumbprint []byte, opts *federation.Options) bool {
	for _, entityType := range entityTypes {
		keys := metadataJWKS(chain.Metadata, entityType, opts)
		if keys == nil {
			continue
		}

		for _, key := range keys.Keys {
			if candidate, err := key.Thumbprint(crypto.SHA256); err == nil && bytes.Equal(candidate, thumbprint) {
				return true
			}
		}
	}

	return false
}

func metadataJWKS(metadata federation.Metadata, entityType string, opts *federation.Options) (keys *jose.JSONWebKeySet) {
	value, ok := metadata[entityType][parameterJWKS]
	if !ok {
		return nil
	}

	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}

	if keys, _, err = federation.ParseJWKS(raw, opts); err != nil {
		return nil
	}

	return keys
}

func keyThumbprint(key crypto.PublicKey) (thumbprint []byte, err error) {
	var jwk jose.JSONWebKey

	switch k := key.(type) {
	case *jose.JSONWebKey:
		if k == nil {
			return nil, errNilKey
		}

		jwk = *k
	case jose.JSONWebKey:
		jwk = k
	default:
		jwk = jose.JSONWebKey{Key: key}
	}

	public := jwk.Public()

	return public.Thumbprint(crypto.SHA256)
}
