// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"errors"
)

const (
	// PurposeCredentialIssuer validates the signer of an issued credential.
	PurposeCredentialIssuer Purpose = "credential_issuer" //nolint:gosec // G101: an identifier, not a credential.

	// PurposeStatusList validates the signer of a status list token.
	PurposeStatusList Purpose = "status_list"

	// PurposeKeyAttestation validates the signer of a key attestation.
	PurposeKeyAttestation Purpose = "key_attestation"

	// PurposeWalletAttestation validates the signer of a wallet attestation.
	PurposeWalletAttestation Purpose = "wallet_attestation"

	// PurposeVerifierClientID validates the certificate of a verifier client identifier.
	PurposeVerifierClientID Purpose = "verifier_client_id"
)

const (
	headerX5C = "x5c"
	headerTyp = "typ"

	// compactSegments is the number of segments of a JWS in the compact serialization. RFC 7515 Section 7.1.
	compactSegments = 3

	// maxChainLength matches the certificate chain limit of the jose module.
	maxChainLength = 10
)

var (
	// ErrMissingChain is returned when no certificate chain is present.
	ErrMissingChain = errors.New("x5c certificate chain is missing")

	// ErrMalformedChain is returned when the x5c value is not an array of base64-encoded DER certificates. RFC 7515
	// Section 4.1.6.
	ErrMalformedChain = errors.New("x5c certificate chain is malformed")

	// ErrNoAnchors is returned when no trust anchor is configured for the purpose.
	ErrNoAnchors = errors.New("x5c certificate chain has no trust anchors configured")

	// ErrAnchorProvider is returned, with ErrNoAnchors, when the TrustAnchorProvider returns an error.
	ErrAnchorProvider = errors.New("x5c trust anchor provider failed")

	// ErrChainInvalid is returned when certification path validation fails. RFC 5280 Section 6.1.
	ErrChainInvalid = errors.New("x5c certificate chain is invalid")

	// ErrChainOrder is returned when no certification path follows the x5c order to a trust anchor. RFC 7515
	// Section 4.1.6.
	ErrChainOrder = errors.New("x5c certificate chain is not in certification order")

	// ErrAnchorInChain is returned when the x5c value includes a trust anchor. HAIP 1.0 Section 6.1.1.
	ErrAnchorInChain = errors.New("x5c certificate chain includes a trust anchor")

	// ErrSelfSignedLeaf is returned when the signing certificate is self-signed. HAIP 1.0 Section 6.1.1.
	ErrSelfSignedLeaf = errors.New("x5c signing certificate is self-signed")

	// ErrKeyUsage is returned when the key usage of the signing certificate excludes digital signatures. RFC 5280
	// Section 4.2.1.3.
	ErrKeyUsage = errors.New("x5c signing certificate does not permit digital signatures")

	// ErrRevoked is returned when the revocation checker rejects the chain. RFC 5280 Section 6.1.3.
	ErrRevoked = errors.New("x5c certificate chain failed the revocation check")

	// ErrType is returned when the 'typ' header parameter of a JWS is not the required type. RFC 8725 Section 3.11.
	ErrType = errors.New("jws type is not the required type")

	// ErrAlgorithm is returned when the 'alg' header parameter of a JWS is not a permitted asymmetric algorithm. RFC
	// 8725 Section 3.1.
	ErrAlgorithm = errors.New("jws algorithm is not permitted")

	// ErrSignature is returned when the signature of a JWS does not verify. RFC 7515 Section 5.2.
	ErrSignature = errors.New("jws signature is invalid")
)
