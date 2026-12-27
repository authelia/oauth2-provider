// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

// FederationIssuerTrustChain supplies the OpenID Federation 1.0 Trust Chain of the Credential Issuer for the signed
// metadata of oauth2.NewCredentialIssuerMetadataTrustChainSigner. Chains resolves the Credential Issuer Identifier at
// the time of Clock, to one of TrustAnchors when set, and the subject of the chain is the Credential Issuer Identifier.
// The Resolved Metadata must publish the signing key under its kid in the jwks by value of one of EntityTypes. Name the
// Trust Anchors the Wallets share with the Credential Issuer, which the issuer of a trust_chain header SHOULD select.
//
// The chain is kept until a minute before it expires, so the fields must not change after the first use. Resolution
// holds no lock, so concurrent requests which find no kept chain each resolve it.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
// See: https://openid.net/specs/openid-federation-wallet-1_0.html#section-6.3.1
type FederationIssuerTrustChain struct {
	// Chains resolves the Trust Chain. Required.
	Chains *federation.ChainResolver

	// EntityTypes are the Entity Types whose jwks may publish the signing key, such as
	// federation.EntityTypeOpenIDCredentialIssuer. Required.
	EntityTypes []string

	// TrustAnchors restricts the Trust Anchors of the chain. Empty permits every Trust Anchor of Chains.
	TrustAnchors []string

	// Clock is the clock of the resolution and of the expiry of the kept chain; nil uses the system clock.
	Clock clock.Provider

	mu     sync.Mutex
	cached *federationIssuerChain
}

type federationIssuerChain struct {
	credentialIssuer string
	kid              string
	raw              []string
	expiresAt        time.Time
	refreshAt        time.Time
}

// GetCredentialIssuerTrustChain implements oauth2.CredentialIssuerTrustChainProvider.
func (p *FederationIssuerTrustChain) GetCredentialIssuerTrustChain(ctx context.Context, credentialIssuer, kid string) (raw []string, expiresAt time.Time, err error) {
	if p.Chains == nil {
		return nil, time.Time{}, errFederationNoChainResolver
	}

	if len(p.EntityTypes) == 0 {
		return nil, time.Time{}, errors.New("the federation issuer trust chain has no entity types")
	}

	now := clock.GetClock(ctx, p.Clock)

	if cached := p.kept(credentialIssuer, kid, now.NowUTC()); cached != nil {
		return append([]string(nil), cached.raw...), cached.expiresAt, nil
	}

	opts := []federation.ResolveOption{federation.WithClock(now)}

	if len(p.TrustAnchors) != 0 {
		opts = append(opts, federation.WithTrustAnchors(p.TrustAnchors...))
	}

	chain, err := p.Chains.Resolve(ctx, credentialIssuer, opts...)
	if err != nil {
		return nil, time.Time{}, err
	}

	// OpenID Federation for Wallet Architectures 1.0 Section 6.3.1.
	// ASVS v5.0.0-2.2.3: related data must be consistent, so the Trust Chain must be that of the Credential Issuer.
	if chain.Subject != credentialIssuer {
		return nil, time.Time{}, fmt.Errorf("the trust chain subject '%s' is not the credential issuer '%s'", chain.Subject, credentialIssuer)
	}

	// OpenID4VCI 1.0 Section 12.2.3: the Wallet obtains the key of the kid header from the Trust Chain.
	if trustChainKey(chain, p.EntityTypes, kid, "", &federation.Options{Clock: now}) == nil {
		return nil, time.Time{}, errors.New("the trust chain of the credential issuer publishes no signing key with the 'kid' of the signer")
	}

	raw = chain.Raw()

	// ASVS v5.0.0-15.4.1: state shared between threads must be accessed under a lock.
	p.mu.Lock()
	p.cached = &federationIssuerChain{credentialIssuer: credentialIssuer, kid: kid, raw: raw, expiresAt: chain.ExpiresAt, refreshAt: chain.ExpiresAt.Add(-federationIssuerChainRefreshMargin)}
	p.mu.Unlock()

	return append([]string(nil), raw...), chain.ExpiresAt, nil
}

func (p *FederationIssuerTrustChain) kept(credentialIssuer, kid string, now time.Time) (cached *federationIssuerChain) {
	// ASVS v5.0.0-15.4.1: state shared between threads must be accessed under a lock.
	p.mu.Lock()
	defer p.mu.Unlock()

	// ASVS v5.0.0-9.2.1: a token is only used within its validity period, so a kept chain is replaced before it
	// expires.
	if cached = p.cached; cached != nil && cached.credentialIssuer == credentialIssuer && cached.kid == kid && now.Before(cached.refreshAt) {
		return cached
	}

	return nil
}
