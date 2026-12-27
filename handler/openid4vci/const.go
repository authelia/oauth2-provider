// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"crypto/sha256"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

const (
	statelessNonceSecretMinLength      = 32
	statelessNonceVersion         byte = 1
	statelessNonceKeyInfo              = "authelia.com/provider/oauth2 openid4vci c_nonce"
	statelessNonceKeyLength            = 32
	statelessNonceTimeLength           = 8
	statelessNonceLength               = 1 + statelessNonceTimeLength + sha256.Size

	// ASVS v5.0.0-9.2.1: a token is only accepted within a limited time, which is 5 minutes for a nonce.
	defaultNonceLifespan = 5 * time.Minute

	credentialOfferHandleKeyInfo      = "authelia.com/provider/oauth2 openid4vci credential offer handle" //nolint:gosec // G101: key derivation label, not a credential.
	credentialOfferHandleRandomLength = 32
	credentialOfferHandleLength       = credentialOfferHandleRandomLength + sha256.Size

	credentialOfferTxCodeKeyInfo = "authelia.com/provider/oauth2 openid4vci credential offer tx_code" //nolint:gosec // G101: key derivation label, not a credential.

	// credentialProofRSAMinimumKeySize is the smallest accepted modulus for an RSA key proof key, per RFC 7518
	// Sections 3.3 and 3.5.
	// MISS ASVS v5.0.0-11.2.3: a cryptographic primitive must have at least 128 bits of security. An RSA key of 2048
	// bits, which has about 112, is accepted as RFC 7518 permits it, and the minimum is not configurable.
	credentialProofRSAMinimumKeySize = 2048

	// credentialProofHeaderKeyAttestation is the key proof header carrying a key attestation, refused unless key
	// attestations are configured.
	credentialProofHeaderKeyAttestation = "key_attestation"

	keyAttestationClaimAttestedKeys       = "attested_keys"
	keyAttestationClaimKeyStorage         = "key_storage"
	keyAttestationClaimUserAuthentication = "user_authentication"
	keyAttestationClaimCertification      = "certification"
	keyAttestationClaimStatus             = "status"

	federationHeaderTrustChain = "trust_chain"
	federationParameterJWKS    = "jwks"

	// federationIssuerChainRefreshMargin is how long before its expiry a kept Trust Chain is resolved again.
	federationIssuerChainRefreshMargin = time.Minute
)

// credentialProofRefusedHeaders is the key proof headers refused because the holder key is bound by 'jwk' only, also
// with a key attestation, which carries its own 'trust_chain' (OpenID4VCI 1.0 Appendix D.1 and Appendix F.1).
var credentialProofRefusedHeaders = []string{consts.JSONWebTokenHeaderKeyIdentifier, "x5c", federationHeaderTrustChain}

var (
	_ oauth2.AuthorizeEndpointHandler                  = (*AuthorizeHandler)(nil)
	_ oauth2.AuthorizeRequestValidator                 = (*AuthorizeHandler)(nil)
	_ oauth2.CredentialIssuerStrategy                  = (*DefaultStrategy)(nil)
	_ oauth2.CredentialOfferTxCodeStrategy             = (*DefaultStrategy)(nil)
	_ oauth2.TokenEndpointHandler                      = (*PreAuthorizedCodeHandler)(nil)
	_ oauth2.AuthorizationDetailsTokenEndpointHandler  = (*PreAuthorizedCodeHandler)(nil)
	_ oauth2.AuthorizationDetailsTypeValidatingHandler = (*PreAuthorizedCodeHandler)(nil)
	_ oauth2.KeyAttestationKeyResolver                 = (*FederationKeyAttestationResolver)(nil)
	_ oauth2.CredentialIssuerTrustChainProvider        = (*FederationIssuerTrustChain)(nil)
)
