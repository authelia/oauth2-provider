// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
)

// FederationKeyAttestationResolver resolves the key of a key attestation from the OpenID Federation 1.0 Trust Chain of
// its signer; set it as oauth2.CredentialKeyAttestationConfig.Resolver. The 'trust_chain' header is validated by
// Chains without a request at the time of Clock, Accept decides on the chain, and the key is the one the 'kid' header
// names in the jwks of one of EntityTypes of the Resolved Metadata, such as federation.EntityTypeOpenIDWalletProvider.
// Only jwks by value is read. An attestation with an 'x5c' header is verified by its certificate chain and never
// reaches the resolver. An 'iss' claim, when present, must be the subject of the chain.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
// See: https://openid.net/specs/openid-federation-wallet-1_0.html#section-8.5.2
type FederationKeyAttestationResolver struct {
	// Chains validates the Trust Chain against its Trust Anchors. Required.
	Chains *federation.ChainResolver

	// EntityTypes are the Entity Types whose jwks may hold the key. None resolves nothing.
	EntityTypes []string

	// Clock is the clock of the validation; nil uses the system clock.
	Clock clock.Provider

	// Accept decides on the validated Trust Chain, for example by its Trust Anchor or the Trust Marks of its subject.
	// The client is nil when no client authenticated. Nil accepts every chain.
	Accept func(ctx context.Context, client oauth2.Client, chain *federation.TrustChain) (err error)
}

// ResolveKeyAttestationKey implements oauth2.KeyAttestationKeyResolver.
func (r *FederationKeyAttestationResolver) ResolveKeyAttestationKey(ctx context.Context, client oauth2.Client, header, claims map[string]any) (key any, err error) {
	if r.Chains == nil {
		return nil, errFederationNoChainResolver
	}

	raw, err := headerTrustChain(header)
	if err != nil {
		return nil, err
	}

	// OpenID4VCI 1.0 Appendix F.1.
	kid, ok := header[consts.JSONWebTokenHeaderKeyIdentifier].(string)
	if !ok || kid == "" {
		return nil, errors.New("the key attestation has a 'trust_chain' header without a 'kid' header")
	}

	now := clock.GetClock(ctx, r.Clock)

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, so the chain is validated to a
	// configured Trust Anchor.
	chain, err := r.Chains.ValidateTrustChain(raw, federation.WithClock(now))
	if err != nil {
		return nil, fmt.Errorf("the key attestation trust chain is not valid: %w", err)
	}

	// OpenID4VCI 1.0 Appendix D.1: the issuer of the key attestation is its signer, the subject of the chain.
	// ASVS v5.0.0-2.2.3: related data must be consistent, so the issuer must be the subject of the Trust Chain.
	if iss, present := claims[consts.ClaimIssuer]; present && iss != chain.Subject {
		return nil, errors.New("the key attestation 'iss' claim is not the subject of its trust chain")
	}

	if r.Accept != nil {
		if err = r.Accept(ctx, client, chain); err != nil {
			return nil, err
		}
	}

	alg, _ := header[consts.JSONWebTokenHeaderAlgorithm].(string)

	if found := trustChainKey(chain, r.EntityTypes, kid, alg, &federation.Options{Clock: now}); found != nil {
		return found.Key, nil
	}

	return nil, errors.New("the key attestation trust chain publishes no signing key with the 'kid' header")
}

func headerTrustChain(header map[string]any) (raw []string, err error) {
	// OpenID Federation 1.0 Section 4.3.
	values, ok := header[federationHeaderTrustChain].([]any)
	if !ok || len(values) == 0 {
		return nil, errors.New("the key attestation has no 'trust_chain' header which is a non-empty array")
	}

	raw = make([]string, len(values))

	for i, value := range values {
		if raw[i], ok = value.(string); !ok {
			return nil, errors.New("the key attestation 'trust_chain' header is not an array of strings")
		}
	}

	return raw, nil
}

// trustChainKey returns the signing key of kid in the jwks by value of one of entityTypes, whose alg, when set, is alg;
// an empty alg accepts any.
func trustChainKey(chain *federation.TrustChain, entityTypes []string, kid, alg string, opts *federation.Options) (key *jose.JSONWebKey) {
	for _, entityType := range entityTypes {
		value, ok := chain.Metadata[entityType][federationParameterJWKS]
		if !ok {
			continue
		}

		raw, err := json.Marshal(value)
		if err != nil {
			continue
		}

		// OpenID Federation 1.0 Section 5.2.1.
		keys, _, err := federation.ParseJWKS(raw, opts)
		if err != nil {
			continue
		}

		for _, candidate := range keys.Key(kid) {
			// ASVS v5.0.0-9.1.3: key material must come from a trusted source, so the key must be a signing key for the
			// algorithm in the validated metadata.
			if (alg == "" || candidate.Algorithm == "" || candidate.Algorithm == alg) && (candidate.Use == "" || candidate.Use == consts.JSONWebTokenUseSignature) {
				return &candidate
			}
		}
	}

	return nil
}
