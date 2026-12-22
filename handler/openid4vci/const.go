// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"crypto/sha256"
	"errors"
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

	defaultNonceLifespan = 5 * time.Minute

	credentialOfferHandleKeyInfo      = "authelia.com/provider/oauth2 openid4vci credential offer handle" //nolint:gosec // G101: key derivation label, not a credential.
	credentialOfferHandleRandomLength = 32
	credentialOfferHandleLength       = credentialOfferHandleRandomLength + sha256.Size

	credentialOfferTxCodeKeyInfo = "authelia.com/provider/oauth2 openid4vci credential offer tx_code" //nolint:gosec // G101: key derivation label, not a credential.

	// credentialProofRSAMinimumKeySize is the smallest accepted modulus for an RSA key proof key, per RFC 7518
	// Sections 3.3 and 3.5.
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

var errFederationNoChainResolver = errors.New("the federation helper has no chain resolver")

// errInvalidIssuerState is the error for an 'issuer_state' which is unknown, expired or used.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
var errInvalidIssuerState = oauth2.ErrInvalidRequest.WithHint("The 'issuer_state' parameter is invalid, expired, or has already been used.")

// errInvalidPreAuthorizedCode is the error for a pre-authorized code which is unknown, expired or used, or which was
// offered to another client.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.3
var errInvalidPreAuthorizedCode = oauth2.ErrInvalidGrant.WithHint("The pre-authorized code is invalid, expired, or has already been used.")

// errInvalidTxCode is the error for a wrong 'tx_code'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.3
var errInvalidTxCode = oauth2.ErrInvalidGrant.WithHint("The 'tx_code' is invalid, or it was wrong too many times.")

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
