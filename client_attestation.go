// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/x509"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

// ClientAttestationProfile selects the revision of OAuth 2.0 Attestation-Based Client Authentication a Client
// Attestation and its PoP are validated against.
//
// OpenID4VCI 1.0 Section 14.7 and HAIP 1.0 cite draft 07, whose Client Attestation carries 'iss' and may omit 'iat'
// (OpenID4VCI 1.0 Appendix E and I.2), and whose PoP carries 'iss'. A deployment held to OpenID4VCI 1.0 or HAIP 1.0
// conformance for Wallet Attestation selects ClientAttestationDraft07; the default rejects those attestations for the
// missing 'iat'.
type ClientAttestationProfile int

const (
	// ClientAttestationDraft12 validates against draft 12, the zero value and default: the Client Attestation
	// requires 'iat', and 'iss' in the Client Attestation or its PoP is an unknown claim and ignored. It rejects the
	// Wallet Attestations of OpenID4VCI 1.0 Appendix E and I.2, which have no 'iat'.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-4
	ClientAttestationDraft12 ClientAttestationProfile = iota

	// ClientAttestationDraft07 validates against draft 07, which OpenID4VCI 1.0 Section 14.7 and HAIP 1.0 cite: the
	// Client Attestation requires 'iss' and may omit 'iat', and the PoP requires 'iss' equal to the attestation 'sub'.
	// Select it for OpenID4VCI 1.0 and HAIP 1.0 conformance.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07#section-5
	ClientAttestationDraft07
)

// ClientAttestationConfigProvider returns the OAuth 2.0 Attestation-Based Client Authentication configuration. It is
// not part of the Configurator: a Configurator which does not implement it, or returns nil, disables the
// 'attest_jwt_client_auth' method.
type ClientAttestationConfigProvider interface {
	GetClientAttestationConfig(ctx context.Context) (config *ClientAttestationConfig)
}

// ClientAttestationConfig configures the 'attest_jwt_client_auth' client authentication method. The zero value of
// each Allow field applies the HAIP 1.0 Section 4.4.1 restriction.
//
// A Credential Issuer cannot enforce that a wallet uses a Client Attestation with one issuer only or that it carries
// no per-instance identifier (HAIP 1.0 Section 4.4.1, OpenID4VCI 1.0 Section 15.4.4); every instance of a wallet
// shares its 'client_id'.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12
type ClientAttestationConfig struct {
	// Anchors supplies the trust anchors of Client Attesters. It is required. It is asked with the Purpose
	// x5c.PurposeWalletAttestation and the Subject set to the 'client_id' the attestation names. Without scoping the
	// anchors by Subject, any trusted attester can name any wallet's 'client_id'.
	Anchors x5c.TrustAnchorProvider

	// Revocation checks the attester chain after the PoP and replay checks. Nil skips it.
	Revocation x5c.RevocationChecker

	// Status checks the Status List entry a Client Attestation references, after the revocation check. Only
	// statuslist.StatusValid is accepted; a 'status' claim without 'status_list' is ignored. Token Status List
	// Section 8.3.
	Status statuslist.Checker

	// Resolver returns the attester key of a Client Attestation without an x5c header parameter. Nil refuses such an
	// attestation, as HAIP 1.0 Section 4.4.1 requires.
	Resolver ClientAttestationKeyResolver

	// Policy decides on a Client Attestation which passed every check. Nil accepts it.
	Policy ClientAttestationPolicy

	// Profile is the draft revision applied. The zero value is ClientAttestationDraft12; OpenID4VCI 1.0 and HAIP 1.0
	// conformance requires ClientAttestationDraft07.
	Profile ClientAttestationProfile

	// SigningAlgs are the permitted Client Attestation algorithms. Asymmetric algorithms only; the default is ES256
	// (HAIP 1.0 Section 7).
	SigningAlgs []jose.SignatureAlgorithm

	// PoPSigningAlgs are the permitted Client Attestation PoP algorithms. Asymmetric algorithms only; the default is
	// ES256 (HAIP 1.0 Section 7).
	PoPSigningAlgs []jose.SignatureAlgorithm

	// MaxAge is the maximum age of a Client Attestation by its 'iat'. Zero checks 'exp' only. Under
	// ClientAttestationDraft07 an attestation without 'iat' is checked by 'exp' only. An attestation past its 'exp'
	// or older than MaxAge answers 'use_fresh_attestation'. Draft 12 Section 7.4; draft 07 Section 6.2.
	MaxAge time.Duration

	// PoPMaxAge is the acceptance window of the PoP 'iat', extended by the JWT clock skew. The default is 5 minutes.
	// The PoP 'iat' is required under both profiles (draft 12 Section 5.1; draft 07 Section 5.2). A challenge does not
	// relax the window.
	PoPMaxAge time.Duration

	// ChallengeEndpoint is the URL of the challenge endpoint published as 'challenge_endpoint'. Empty serves none.
	// When set, every PoP must carry a valid 'challenge' claim, and one without it or with an invalid one answers
	// 'use_attestation_challenge' with a fresh challenge. Draft 12 Section 6 and Section 7.2 (5); draft 07 Section 8
	// and Section 9 (8).
	ChallengeEndpoint string

	// ChallengeRequired requires a valid 'challenge' claim in every PoP without a challenge endpoint, so a client
	// obtains its challenges from the 'OAuth-Client-Attestation-Challenge' header of responses only. It has no
	// further effect when ChallengeEndpoint is set.
	ChallengeRequired bool

	// ChallengeLifespan is how long a challenge is valid. The default is 5 minutes.
	ChallengeLifespan time.Duration

	// AllowAnchorInChain permits the x5c value to include a trust anchor, outside HAIP 1.0 Section 4.4.1.
	AllowAnchorInChain bool

	// AllowSelfSignedLeaf permits a self-signed attester certificate, outside HAIP 1.0.
	AllowSelfSignedLeaf bool

	// AllowUncheckedStatus accepts a Client Attestation that references a Status List when Status is nil. Token
	// Status List Section 8.3.
	AllowUncheckedStatus bool

	// AllowUnresolvedStatus accepts a Client Attestation whose status cannot be determined. An index outside the
	// Status List is never accepted. Token Status List Section 8.3.
	AllowUnresolvedStatus bool
}

func (c *ClientAttestationConfig) getSigningAlgs() []jose.SignatureAlgorithm {
	if len(c.SigningAlgs) == 0 {
		// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: Only ES256 is accepted unless other algorithms are configured.
		return []jose.SignatureAlgorithm{jose.ES256}
	}

	return slices.Clone(c.SigningAlgs)
}

func (c *ClientAttestationConfig) getPoPSigningAlgs() []jose.SignatureAlgorithm {
	if len(c.PoPSigningAlgs) == 0 {
		// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: Only ES256 is accepted unless other algorithms are configured.
		return []jose.SignatureAlgorithm{jose.ES256}
	}

	return slices.Clone(c.PoPSigningAlgs)
}

func (c *ClientAttestationConfig) getPoPMaxAge() time.Duration {
	if c.PoPMaxAge <= 0 {
		// ASVS v5.0.0-9.2.1: The age of a proof is limited by default.
		return defaultClientAttestationPoPMaxAge
	}

	return c.PoPMaxAge
}

func (c *ClientAttestationConfig) getChallengeLifespan() time.Duration {
	if c.ChallengeLifespan <= 0 {
		// ASVS v5.0.0-9.2.1: The lifetime of a challenge is limited by default.
		return defaultClientAttestationChallengeLifespan
	}

	return c.ChallengeLifespan
}

// providesChallenges reports whether the server provides challenges. Draft 12 Section 7.2 (5).
func (c *ClientAttestationConfig) providesChallenges() bool {
	return c.ChallengeEndpoint != "" || c.ChallengeRequired
}

// ClientAttestation is a verified Client Attestation JWT.
type ClientAttestation struct {
	// Subject is the 'sub' claim, the 'client_id'.
	Subject string

	// Issuer is the 'iss' claim: required under ClientAttestationDraft07, informational under draft 12.
	Issuer string

	// IssuedAt, NotBefore and ExpiresAt are the 'iat', 'nbf' and 'exp' claims; zero when absent.
	IssuedAt, NotBefore, ExpiresAt time.Time

	// Key is the Client Instance Key from 'cnf.jwk'.
	Key *jose.JSONWebKey

	// Thumbprint is the RFC 7638 SHA-256 JWK Thumbprint of Key.
	Thumbprint string

	// Chain is the validated attester chain, leaf first, ending with the trust anchor. Nil when the Resolver supplied
	// the attester key.
	Chain []*x509.Certificate

	// WalletName and WalletLink are the OpenID4VCI 1.0 Appendix E claims.
	WalletName, WalletLink string

	// Status is the 'status' claim, if any.
	Status map[string]any

	// Claims are every claim of the Client Attestation.
	Claims map[string]any
}

// ClientAttestationPolicy decides whether a verified Client Attestation is acceptable for the client.
type ClientAttestationPolicy interface {
	CheckClientAttestation(ctx context.Context, client Client, attestation *ClientAttestation) (err error)
}

// ClientAttestationKeyResolver returns the verification key of a Client Attestation without an x5c header parameter.
// The claims are not yet verified when it is called.
type ClientAttestationKeyResolver interface {
	ResolveClientAttestationKey(ctx context.Context, client Client, header, claims map[string]any) (key any, err error)
}

// ClientAttestationBoundSession is implemented by sessions which bind a refresh token to a Client Instance Key. A
// session type which does not implement it makes the token endpoint fail for a client authenticated with a Client
// Attestation.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-10.3
type ClientAttestationBoundSession interface {
	// SetClientAttestationJWKThumbprint records the RFC 7638 thumbprint of the Client Instance Key.
	SetClientAttestationJWKThumbprint(jkt string)

	// GetClientAttestationJWKThumbprint returns the bound thumbprint, or an empty string when the session is not
	// bound to a Client Instance Key.
	GetClientAttestationJWKThumbprint() (jkt string)
}

// ClientAttestationHolder carries the Client Attestation verified for a request to the phases that run after client
// authentication. NewAccessRequest installs it under ClientAttestationContextKey.
type ClientAttestationHolder struct {
	// Attestation is the verified Client Attestation, or nil when none was published.
	Attestation *ClientAttestation
}

// PublishClientAttestation records a verified Client Attestation for the rest of the request. It does nothing when
// the context carries no holder, which is every endpoint but the token endpoint.
func PublishClientAttestation(ctx context.Context, attestation *ClientAttestation) {
	if holder, ok := ctx.Value(ClientAttestationContextKey).(*ClientAttestationHolder); ok && holder != nil {
		holder.Attestation = attestation
	}
}

// GetClientAttestation returns the Client Attestation published for this request, or nil when none was published.
func GetClientAttestation(ctx context.Context) (attestation *ClientAttestation) {
	if holder, ok := ctx.Value(ClientAttestationContextKey).(*ClientAttestationHolder); ok && holder != nil {
		return holder.Attestation
	}

	return nil
}

func getClientAttestationConfig(ctx context.Context, config any) (attestation *ClientAttestationConfig) {
	if provider, ok := config.(ClientAttestationConfigProvider); ok {
		return provider.GetClientAttestationConfig(ctx)
	}

	return nil
}
