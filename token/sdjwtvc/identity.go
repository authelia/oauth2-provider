// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"context"
	"crypto/x509"

	"authelia.com/provider/jose"
)

// IssuerIdentity is the Issuer as determined by a key discovery and validation mechanism. Section 2.5.
type IssuerIdentity struct {
	// Mechanism is MechanismX5C or the name the resolver reports.
	Mechanism string

	// Certificate is the end-entity certificate, whose subject is the Issuer, when Mechanism is MechanismX5C.
	Certificate *x509.Certificate

	// Chain is the validated x5c chain ending with the trust anchor that validated it.
	Chain []*x509.Certificate

	// ClaimedIssuer is the iss claim. It is not authenticated by the x5c mechanism.
	ClaimedIssuer string

	// Key is the public key that verified the Issuer-signed JWT.
	Key any
}

// IssuerKeyProvider supplies the issuance key, its algorithm and its x5c chain without the trust anchor. HAIP
// Section 6.1.1.
type IssuerKeyProvider interface {
	GetCredentialSigningKey(ctx context.Context, vct string) (key any, alg jose.SignatureAlgorithm, chain []*x509.Certificate, err error)
}

// IssuerKeyResolver resolves and validates the Issuer key through a mechanism other than x5c, such as JWT VC Issuer
// Metadata. The returned identity must carry the Key. The header and payload are validated afterwards and must not be
// modified. Section 2.5.
type IssuerKeyResolver interface {
	ResolveIssuerKey(ctx context.Context, header, payload map[string]any) (identity *IssuerIdentity, err error)
}

// IssuerBinder applies the verifier policy binding the identity to the Issuer, for example binding iss to the
// end-entity certificate. Section 2.5.
type IssuerBinder interface {
	BindIssuer(ctx context.Context, identity *IssuerIdentity, payload map[string]any) error
}
