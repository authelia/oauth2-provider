// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/x5c"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialIssuerMetadataSigner signs the Credential Issuer metadata with a dedicated key, carrying its certificate
// chain in the 'x5c' header, or its 'kid' and OpenID Federation 1.0 Trust Chain in the 'kid' and 'trust_chain' headers.
// Build it with NewCredentialIssuerMetadataSigner or NewCredentialIssuerMetadataTrustChainSigner.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-4.1
type CredentialIssuerMetadataSigner struct {
	key        any
	alg        jose.SignatureAlgorithm
	x5c        []string
	kid        string
	trustChain CredentialIssuerTrustChainProvider
	lifespan   time.Duration

	notBefore time.Time
	notAfter  time.Time
}

// NewCredentialIssuerMetadataSigner checks and returns a signer of the Credential Issuer metadata. The clock is
// required, and should be the clock of the configuration. The key is any key jose signs with, such as a
// [crypto.Signer], a [jose.OpaqueSigner] or a private [jose.JSONWebKey], and alg is its digital signature algorithm.
// The chain is the certificate chain of the key, leaf first, without the trust anchor. When anchors is not nil the
// chain must validate against its trust anchors for [x5c.PurposeCredentialIssuer] at the time of the clock, and the
// validity period of the chain is checked again under the configured clock each time the metadata is signed. A
// lifespan greater than 0 sets 'exp' that long after 'iat' and must be at least one second. Errors wrap
// ErrServerError.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-4.1
func NewCredentialIssuerMetadataSigner(ctx context.Context, clock clock.Clock, key any, alg jose.SignatureAlgorithm, chain []*x509.Certificate, anchors x5c.TrustAnchorProvider, lifespan time.Duration) (signer *CredentialIssuerMetadataSigner, err error) {
	if err = checkCredentialIssuerMetadataSignerArguments(clock, key, alg, chain, lifespan); err != nil {
		return nil, err
	}

	signer = &CredentialIssuerMetadataSigner{key: key, alg: alg, x5c: make([]string, len(chain)), lifespan: lifespan}

	for i, certificate := range chain {
		if certificate == nil {
			return nil, errorsx.WithStack(ErrServerError.WithDebug("The signed metadata certificate chain has a nil certificate."))
		}

		// RFC 7515 Section 4.1.6.
		signer.x5c[i] = base64.StdEncoding.EncodeToString(certificate.Raw)

		if i == 0 || certificate.NotBefore.After(signer.notBefore) {
			signer.notBefore = certificate.NotBefore
		}

		if i == 0 || certificate.NotAfter.Before(signer.notAfter) {
			signer.notAfter = certificate.NotAfter
		}
	}

	if err = checkCredentialIssuerMetadataChain(chain); err != nil {
		return nil, err
	}

	if err = signer.checkKey(chain[0]); err != nil {
		return nil, err
	}

	if anchors != nil {
		// HAIP 1.0 Section 4.1.
		if _, err = x5c.Verify(ctx, chain, &x5c.Policy{Anchors: anchors, Purpose: x5c.PurposeCredentialIssuer, Clock: clock}); err != nil {
			return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The signed metadata certificate chain does not validate against the trust anchors."))
		}
	}

	return signer, nil
}

// CredentialIssuerTrustChainProvider supplies the OpenID Federation 1.0 Trust Chain of the Credential Issuer for the
// 'trust_chain' header of the signed metadata: the Entity Statements from the Entity Configuration of the Credential
// Issuer Identifier to a Trust Anchor, which publishes the signing key under kid, and the expiration time of the chain,
// the earliest 'exp' Claim of its statements. It is asked each time the metadata is signed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.4
type CredentialIssuerTrustChainProvider interface {
	GetCredentialIssuerTrustChain(ctx context.Context, credentialIssuer, kid string) (chain []string, expiresAt time.Time, err error)
}

// NewCredentialIssuerMetadataTrustChainSigner checks and returns a signer of the Credential Issuer metadata which
// conveys its key with the 'kid' and 'trust_chain' headers in place of 'x5c', for a Wallet which establishes trust in
// the Credential Issuer through OpenID Federation 1.0; HAIP 1.0 Section 4.1 requires 'x5c', so this is outside HAIP.
// The key and alg are as for NewCredentialIssuerMetadataSigner, kid names the public key in the jwks the Credential
// Issuer publishes in its federation metadata, and chains supplies the Trust Chain. A lifespan greater than 0 sets
// 'exp' that long after 'iat' and must be at least one second. The 'exp' is never after the expiration time of the
// Trust Chain, and is that time when the lifespan is 0. Errors wrap ErrServerError.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
func NewCredentialIssuerMetadataTrustChainSigner(key any, alg jose.SignatureAlgorithm, kid string, chains CredentialIssuerTrustChainProvider, lifespan time.Duration) (signer *CredentialIssuerMetadataSigner, err error) {
	if err = checkCredentialIssuerMetadataSigning(key, alg, lifespan); err != nil {
		return nil, err
	}

	if kid == "" {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The signed metadata key id is empty."))
	}

	if reflection.IsNil(chains) {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The signed metadata trust chain provider is nil."))
	}

	signer = &CredentialIssuerMetadataSigner{key: key, alg: alg, kid: kid, trustChain: chains, lifespan: lifespan}

	if _, err = signer.signPayload(credentialIssuerMetadataSignerProbe, nil); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The signed metadata key cannot sign with the algorithm '%s'.", alg))
	}

	return signer, nil
}

// checkCredentialIssuerMetadataSignerArguments checks the arguments of NewCredentialIssuerMetadataSigner which need no
// certificate parsing.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
func checkCredentialIssuerMetadataSignerArguments(clock clock.Clock, key any, alg jose.SignatureAlgorithm, chain []*x509.Certificate, lifespan time.Duration) (err error) {
	if err = checkCredentialIssuerMetadataSigning(key, alg, lifespan); err != nil {
		return err
	}

	if reflection.IsNil(clock) {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata clock is nil."))
	}

	if len(chain) == 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata certificate chain is empty."))
	}

	return nil
}

func checkCredentialIssuerMetadataSigning(key any, alg jose.SignatureAlgorithm, lifespan time.Duration) (err error) {
	// OpenID4VCI 1.0 Section 12.2.3.
	switch alg {
	// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may sign, and never none. Symmetric algorithms are refused as
	// well.
	case "", consts.JSONWebTokenAlgNone, jose.HS256, jose.HS384, jose.HS512:
		return errorsx.WithStack(ErrServerError.WithDebugf("The signed metadata algorithm '%s' is not a digital signature algorithm.", alg))
	}

	if key == nil {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata signing key is nil."))
	}

	if lifespan < 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata lifespan must not be negative."))
	}

	// RFC 7519 Section 4.1.4: 'exp' is in whole seconds and must be after 'iat'.
	if lifespan > 0 && lifespan < time.Second {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata lifespan must be zero or at least one second."))
	}

	return nil
}

// validateCredentialIssuerSignedMetadata refuses a signer not built with NewCredentialIssuerMetadataSigner or
// NewCredentialIssuerMetadataTrustChainSigner.
func validateCredentialIssuerSignedMetadata(config *CredentialIssuerConfig) error {
	if signer := config.SignedMetadata; signer != nil && (signer.key == nil || (len(signer.x5c) == 0 && signer.trustChain == nil)) {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata signer must be built with NewCredentialIssuerMetadataSigner or NewCredentialIssuerMetadataTrustChainSigner."))
	}

	return nil
}

// checkCredentialIssuerMetadataChain refuses a self-signed leaf and any self-signed certificate in the chain. HAIP 1.0
// Section 4.1.
func checkCredentialIssuerMetadataChain(chain []*x509.Certificate) error {
	// ASVS v5.0.0-9.1.3: Keys must come from a trusted source. A self-signed certificate can not be the signer.
	if x5c.IsSelfSigned(chain[0]) {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata leaf certificate is self-signed."))
	}

	// ASVS v5.0.0-9.1.3: Keys must come from a trusted source. The trust anchor is not conveyed, as the verifier must
	// already have it.
	if slices.ContainsFunc(chain[1:], x5c.IsSelfSigned) {
		return errorsx.WithStack(ErrServerError.WithDebug("The signed metadata certificate chain has a self-signed certificate."))
	}

	return nil
}

// checkKey requires the key to sign with the algorithm and to match the leaf certificate, by signing a probe payload
// and verifying it under the leaf public key. HAIP 1.0 Section 4.1.
func (s *CredentialIssuerMetadataSigner) checkKey(leaf *x509.Certificate) error {
	token, err := s.signPayload(credentialIssuerMetadataSignerProbe, nil)
	if err != nil {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The signed metadata key cannot sign with the algorithm '%s'.", s.alg))
	}

	// ASVS v5.0.0-9.1.2: A token must be signed with the expected algorithm. The result is parsed with only the
	// configured algorithm and verified with the published key.
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{s.alg})
	if err == nil {
		_, err = jws.Verify(leaf.PublicKey)
	}

	if err != nil {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The signed metadata signing key does not match the leaf certificate."))
	}

	return nil
}

// sign returns the signed metadata: every member as a top-level claim, 'iss' and 'sub' as the Credential Issuer
// identifier, 'iat' as now, and 'exp' when the lifespan is greater than 0, capped at the expiration time of the Trust
// Chain of the 'trust_chain' header.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
func (s *CredentialIssuerMetadataSigner) sign(ctx context.Context, now time.Time, metadata *CredentialIssuerMetadata) (token string, err error) {
	// HAIP 1.0 Section 4.1.
	// ASVS v5.0.0-9.2.1: A token must only be valid in its time span. Nothing is signed outside the validity of the
	// certificate.
	if len(s.x5c) != 0 && (now.Before(s.notBefore) || now.After(s.notAfter)) {
		return "", errorsx.WithStack(ErrServerError.WithDebugf("The signed metadata certificate chain is not valid at '%s'; it is valid from '%s' to '%s'.", now.Format(time.RFC3339), s.notBefore.Format(time.RFC3339), s.notAfter.Format(time.RFC3339)))
	}

	var expiresAt time.Time

	if s.lifespan > 0 {
		expiresAt = now.Add(s.lifespan)
	}

	trustChain, expiresAt, err := s.getTrustChain(ctx, now, metadata.CredentialIssuer, expiresAt)
	if err != nil {
		return "", err
	}

	var claims map[string]any

	if claims, err = metadata.Parameters(); err != nil {
		return "", err
	}

	if err = checkCredentialIssuerMetadataClaims(claims); err != nil {
		return "", err
	}

	claims[consts.ClaimIssuer] = metadata.CredentialIssuer
	claims[consts.ClaimSubject] = metadata.CredentialIssuer
	claims[consts.ClaimIssuedAt] = now.Unix()

	if !expiresAt.IsZero() {
		// ASVS v5.0.0-9.2.1: A token must carry its validity time span. The expiration is set when a lifespan is
		// configured or the chain has one.
		claims[consts.ClaimExpirationTime] = expiresAt.Unix()
	}

	var data []byte

	if data, err = json.Marshal(claims); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The signed metadata claims could not be marshaled."))
	}

	if token, err = s.signPayload(data, trustChain); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The signed metadata could not be signed."))
	}

	return token, nil
}

// getTrustChain returns the Trust Chain of the 'trust_chain' header, if any, and expiresAt capped at its expiration
// time, which must be after now.
func (s *CredentialIssuerMetadataSigner) getTrustChain(ctx context.Context, now time.Time, credentialIssuer string, expiresAt time.Time) (trustChain []string, capped time.Time, err error) {
	if s.trustChain == nil {
		return nil, expiresAt, nil
	}

	var chainExpiresAt time.Time

	if trustChain, chainExpiresAt, err = s.trustChain.GetCredentialIssuerTrustChain(ctx, credentialIssuer, s.kid); err != nil {
		return nil, time.Time{}, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The signed metadata trust chain could not be obtained: %s.", err))
	}

	if len(trustChain) == 0 {
		return nil, time.Time{}, errorsx.WithStack(ErrServerError.WithDebug("The signed metadata trust chain is empty."))
	}

	// OpenID Federation 1.0 Section 10.4: the key in the chain is trusted only until the chain expires.
	if expiresAt.IsZero() || chainExpiresAt.Before(expiresAt) {
		expiresAt = chainExpiresAt
	}

	// ASVS v5.0.0-9.2.1: A token must only be valid in its time span. One which would already be expired is not issued.
	if !expiresAt.Truncate(time.Second).After(now) {
		return nil, time.Time{}, errorsx.WithStack(ErrServerError.WithDebugf("The signed metadata trust chain expires at '%s', which is not after '%s'.", chainExpiresAt.Format(time.RFC3339), now.Format(time.RFC3339)))
	}

	return trustChain, expiresAt, nil
}

// signPayload signs the payload with the 'typ' header, and the 'x5c' header or the 'kid' and 'trust_chain' headers.
// OpenID4VCI 1.0 Section 12.2.3, HAIP 1.0 Section 4.1, OpenID Federation 1.0 Section 4.3.
func (s *CredentialIssuerMetadataSigner) signPayload(payload []byte, trustChain []string) (token string, err error) {
	// ASVS v5.0.0-9.2.2: A token must be identifiable by its type. The explicit typ header prevents its use as another
	// kind of JWT.
	opts := (&jose.SignerOptions{}).WithType(CredentialIssuerMetadataJWTType)

	if len(s.x5c) != 0 {
		opts = opts.WithHeader(vciHeaderX5C, s.x5c)
	}

	if s.kid != "" {
		opts = opts.WithHeader(jose.HeaderKey(consts.JSONWebTokenHeaderKeyIdentifier), s.kid)
	}

	if len(trustChain) != 0 {
		opts = opts.WithHeader(vciHeaderTrustChain, trustChain)
	}

	var signer jose.Signer

	if signer, err = jose.NewSigner(jose.SigningKey{Algorithm: s.alg, Key: s.key}, opts); err != nil {
		return "", err
	}

	var signed *jose.JSONWebSignature

	if signed, err = signer.Sign(payload); err != nil {
		return "", err
	}

	return signed.CompactSerialize()
}

// checkCredentialIssuerMetadataClaims refuses a metadata member which collides with a registered JWT claim.
func checkCredentialIssuerMetadataClaims(claims map[string]any) error {
	for _, name := range credentialIssuerMetadataReservedClaims {
		// ASVS v5.0.0-2.2.3: Combined values must be consistent. The metadata can not set a claim the signer owns.
		if _, ok := claims[name]; ok {
			return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer metadata member '%s' collides with a JWT claim.", name))
		}
	}

	return nil
}

// credentialIssuerMetadataPrefersJWT reports whether the Accept header values give 'application/jwt' a weight strictly
// greater than 'application/json', which '*/*' and 'application/*' also match, the most specific range taking
// precedence. A range absent or of weight 0 is not acceptable, and a malformed header selects JSON. Elements are split
// on every comma, so a quoted parameter value containing a comma leaves a malformed element and JSON is served.
//
// See: https://www.rfc-editor.org/rfc/rfc9110#section-12.5.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.2
func credentialIssuerMetadataPrefersJWT(values []string) bool {
	var (
		jwtWeight, jsonWeight float64
		jsonPrecedence        int
	)

	for _, value := range values {
		for element := range strings.SplitSeq(value, ",") {
			if element = strings.TrimSpace(element); element == "" {
				continue
			}

			mediaRange, weight, ok := parseMediaRange(element)
			if !ok {
				return false
			}

			precedence := 0

			switch mediaRange {
			case consts.ContentTypeApplicationJWT:
				jwtWeight = max(jwtWeight, weight)

				continue
			case vciMediaRangeAny:
				precedence = 1
			case vciMediaRangeAnyApp:
				precedence = 2
			case consts.MediaTypeApplicationJSON:
				precedence = 3
			default:
				continue
			}

			switch {
			case precedence > jsonPrecedence:
				jsonPrecedence, jsonWeight = precedence, weight
			case precedence == jsonPrecedence:
				jsonWeight = max(jsonWeight, weight)
			}
		}
	}

	return jwtWeight > jsonWeight
}

// parseMediaRange parses a media range of an Accept header into its lowercase type and subtype and its weight, which
// defaults to 1. RFC 9110 Section 12.4.2, Section 12.5.1.
func parseMediaRange(element string) (mediaRange string, weight float64, ok bool) {
	parts := strings.Split(element, ";")

	mediaRange = strings.ToLower(strings.TrimSpace(parts[0]))

	kind, subtype, found := strings.Cut(mediaRange, "/")
	if !found || kind == "" || subtype == "" || strings.ContainsAny(mediaRange, " \t") || (kind == "*" && subtype != "*") {
		return "", 0, false
	}

	weight = 1

	for _, parameter := range parts[1:] {
		name, value, found := strings.Cut(strings.TrimSpace(parameter), "=")
		if !found || strings.TrimSpace(name) == "" {
			return "", 0, false
		}

		if !strings.EqualFold(strings.TrimSpace(name), vciMediaParameterWeight) {
			continue
		}

		value = strings.TrimSpace(value)

		if !regexMediaRangeWeight.MatchString(value) {
			return "", 0, false
		}

		var err error

		if weight, err = strconv.ParseFloat(value, 64); err != nil {
			return "", 0, false
		}

		break
	}

	return mediaRange, weight, true
}
