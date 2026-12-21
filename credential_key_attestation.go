// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/x509"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

// CredentialKeyAttestationConfig enables key attestations at the Credential Endpoint, in the 'key_attestation' header
// of a 'jwt' key proof and as the 'attestation' proof type. The zero value of each Allow field applies the HAIP 1.0
// Section 4.5.1 restriction.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-4.5.1
type CredentialKeyAttestationConfig struct {
	// Anchors supplies the trust anchors of key attesters. It is required. It is asked with the Purpose
	// x5c.PurposeKeyAttestation and the CredentialType set to the 'vct' of the requested credential configuration.
	Anchors x5c.TrustAnchorProvider

	// Revocation checks the attester chain after the signature verifies. Nil skips it.
	Revocation x5c.RevocationChecker

	// Status checks the Status List entry a key attestation references, after every other check and before the
	// Policy. Only statuslist.StatusValid is accepted; a 'status' claim without 'status_list' is ignored. Token Status
	// List Section 8.3.
	Status statuslist.Checker

	// Resolver returns the attester key of a key attestation without an x5c header parameter. Nil refuses such an
	// attestation, as HAIP 1.0 Section 4.5.1 requires.
	Resolver KeyAttestationKeyResolver

	// Policy decides on a key attestation which passed every check. Nil accepts it.
	Policy KeyAttestationPolicy

	// AllowAnchorInChain permits the x5c value to include a trust anchor, outside HAIP 1.0 Section 4.5.1.
	AllowAnchorInChain bool

	// AllowSelfSignedLeaf permits a self-signed attester certificate, outside HAIP 1.0 Section 4.5.1.
	AllowSelfSignedLeaf bool

	// AllowUncheckedStatus accepts a key attestation that references a Status List when Status is nil. Token Status
	// List Section 8.3.
	AllowUncheckedStatus bool

	// AllowUnresolvedStatus accepts a key attestation whose status cannot be determined. An index outside the Status
	// List is never accepted. Token Status List Section 8.3.
	AllowUnresolvedStatus bool
}

// KeyAttestationPolicy decides whether a verified key attestation is acceptable for the client and the credential
// configuration. The client is nil when no client authenticated. The attested keys are not constrained by key type
// beyond the proof key strength rule, so a policy may constrain them.
type KeyAttestationPolicy interface {
	CheckKeyAttestation(ctx context.Context, client Client, configuration *CredentialConfiguration, attestation *KeyAttestation) (err error)
}

// KeyAttestationKeyResolver returns the verification key of a key attestation without an x5c header parameter. The
// claims are not yet verified when it is called, and the client is nil when no client authenticated.
type KeyAttestationKeyResolver interface {
	ResolveKeyAttestationKey(ctx context.Context, client Client, header, claims map[string]any) (key any, err error)
}

// KeyAttestationRequirement is the key attestation a credential configuration requires, published as
// 'key_attestations_required' on each of its proof types. Each non-empty list requires the attestation to carry at
// least one of its values in the matching claim; an empty requirement accepts any key attestation.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type KeyAttestationRequirement struct {
	// KeyStorage is the accepted 'key_storage' values, such as 'iso_18045_high'.
	KeyStorage []string

	// UserAuthentication is the accepted 'user_authentication' values.
	UserAuthentication []string
}

// KeyAttestation is a verified key attestation. Its claims are statements of the Wallet Provider or the key storage
// component; the Credential Issuer cannot check that the Wallet Provider verified them (OpenID4VCI 1.0 Appendix D).
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D.1
type KeyAttestation struct {
	// IssuedAt and ExpiresAt are the 'iat' and 'exp' claims; ExpiresAt is zero when absent.
	IssuedAt, ExpiresAt time.Time

	// AttestedKeys are the public keys of the 'attested_keys' claim, in claim order without repeats.
	AttestedKeys []*jose.JSONWebKey

	// KeyStorage and UserAuthentication are the 'key_storage' and 'user_authentication' claims; nil when absent.
	KeyStorage, UserAuthentication []string

	// Certification is the 'certification' claim, if any.
	Certification string

	// Status is the 'status' claim, if any.
	Status map[string]any

	// Chain is the validated attester chain, leaf first, ending with the trust anchor. Nil when the Resolver supplied
	// the attester key.
	Chain []*x509.Certificate

	// Claims are every claim of the key attestation.
	Claims map[string]any
}

// CredentialProofs is the one member of the 'proofs' parameter of a Credential Request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
type CredentialProofs struct {
	// Type is the proof type, CredentialProofTypeJWT or CredentialProofTypeAttestation.
	Type string

	// Values are the proofs, in request order.
	Values []string
}

// CredentialProofResult is the holder keys of validated key proofs.
type CredentialProofResult struct {
	// Keys are the holder keys; one credential is issued for each, up to the batch size.
	Keys []*jose.JSONWebKey

	// Attestations has the length of Keys: Attestations[i] attests Keys[i], or is nil when Keys[i] is not attested.
	Attestations []*KeyAttestation
}
