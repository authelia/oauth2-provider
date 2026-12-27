// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"context"
	"crypto/x509"

	"authelia.com/provider/oauth2/clock"
)

// Purpose identifies the use of a certificate chain so the application can select the trust anchors permitted for it.
type Purpose string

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

// AnchorRequest describes the chain the trust anchors are requested for.
type AnchorRequest struct {
	// Purpose is the use of the chain.
	Purpose Purpose

	// CredentialType is the credential type, such as the vct of an SD-JWT VC, when known. It is unauthenticated at
	// the time of the request and only informs anchor selection.
	CredentialType string

	// Subject is the entity the chain speaks for, such as the client identifier a wallet attestation names, when
	// known. It is unauthenticated at the time of the request and only informs anchor selection.
	Subject string
}

// TrustAnchorProvider returns the trust anchors permitted for a request. SD-JWT VC Section 2.5.
type TrustAnchorProvider interface {
	GetTrustAnchors(ctx context.Context, request *AnchorRequest) (anchors []*x509.Certificate, err error)
}

// RevocationChecker checks the revocation status of a validated chain, which runs from the signing certificate to the
// trust anchor. RFC 5280 Section 6.1.3.
type RevocationChecker interface {
	CheckRevocation(ctx context.Context, chain []*x509.Certificate) (err error)
}

// Policy configures chain validation. The zero value of each Allow field applies the HAIP 1.0 Section 6.1.1
// restriction.
type Policy struct {
	// Anchors supplies the trust anchors. It is required.
	Anchors TrustAnchorProvider

	// Purpose is passed to Anchors.
	Purpose Purpose

	// CredentialType is passed to Anchors.
	CredentialType string

	// Subject is passed to Anchors.
	Subject string

	// KeyUsages are the extended key usages the signing certificate must permit. Empty permits any usage.
	KeyUsages []x509.ExtKeyUsage

	// Clock supplies the validation time. Nil uses the system time.
	Clock clock.Clock

	// AllowAnchorInChain permits the x5c value to include a trust anchor.
	AllowAnchorInChain bool

	// AllowSelfSignedLeaf permits a self-signed signing certificate.
	AllowSelfSignedLeaf bool

	// Revocation checks the validated chain. Nil skips revocation checking. The chain is path-validated when the
	// check runs, but a caller that has not yet verified a signature made with the leaf key must leave this nil and
	// run the check after that signature verifies.
	Revocation RevocationChecker
}

// Result is a validated chain.
type Result struct {
	// Leaf is the signing certificate.
	Leaf *x509.Certificate

	// Chain is the x5c certificates in order followed by the trust anchor, unless the x5c value ends with it.
	Chain []*x509.Certificate

	// Anchor is the trust anchor.
	Anchor *x509.Certificate
}
