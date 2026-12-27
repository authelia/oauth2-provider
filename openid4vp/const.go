// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/x5c"
)

const (
	// ResponseModeDirectPost is the unencrypted response mode. OpenID4VP 1.0 Section 8.2.
	ResponseModeDirectPost = "direct_post"

	// ResponseModeDirectPostJWT is the encrypted response mode and the default. OpenID4VP 1.0 Section 8.3.1, HAIP 1.0
	// Section 5.
	ResponseModeDirectPostJWT = "direct_post.jwt"

	// ResponseModeDCAPI is the unencrypted response mode of the Digital Credentials API. OpenID4VP 1.0 Appendix A.2.
	ResponseModeDCAPI = "dc_api"

	// ResponseModeDCAPIJWT is the encrypted response mode of the Digital Credentials API and its default. OpenID4VP 1.0
	// Appendix A.2, HAIP 1.0 Section 5.2.
	ResponseModeDCAPIJWT = "dc_api.jwt"
)

const (
	// ProtocolUnsigned is the Digital Credentials API protocol of an unsigned request. OpenID4VP 1.0 Appendix A.1.
	ProtocolUnsigned = "openid4vp-v1-unsigned"

	// ProtocolSigned is the Digital Credentials API protocol of a signed request in JWS Compact Serialization.
	// OpenID4VP 1.0 Appendix A.1.
	ProtocolSigned = "openid4vp-v1-signed"
)

const (
	// WalletSchemeOpenID4VP is the default authorization endpoint of the Wallet. OpenID4VP 1.0 Section 13.1.2.
	WalletSchemeOpenID4VP = "openid4vp://"

	// WalletSchemeHAIP is the authorization endpoint of a HAIP Wallet. HAIP 1.0 Section 5.1.
	WalletSchemeHAIP = "haip-vp://"
)

const (
	// AudienceSelfIssuedV2 is the aud of a Request Object under static discovery. OpenID4VP 1.0 Section 5.8.
	AudienceSelfIssuedV2 = "https://self-issued.me/v2"

	// ContentTypeRequestObject is the content type of the Request URI response. OpenID4VP 1.0 Section 5.10.1.
	ContentTypeRequestObject = "application/oauth-authz-req+jwt"
)

const (
	// DefaultTransactionLifespan is the default lifespan of a transaction.
	DefaultTransactionLifespan = 5 * time.Minute

	// DefaultMaxResponseBytes is the default limit on the body of a response.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a response is limited to 1 MiB by default.
	DefaultMaxResponseBytes int64 = 1048576

	// DefaultMaxPresentationBytes is the default limit on each presentation.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a presentation is limited to 256 KiB by default.
	DefaultMaxPresentationBytes = 262144

	// DefaultMaxPresentations is the default limit on the presentations of one VP Token.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a response is limited to 16 presentations by default.
	DefaultMaxPresentations = 16
)

const (
	// WalletErrorInvalidScope is the invalid_scope error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorInvalidScope = "invalid_scope"

	// WalletErrorInvalidRequest is the invalid_request error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorInvalidRequest = "invalid_request"

	// WalletErrorInvalidClient is the invalid_client error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorInvalidClient = "invalid_client"

	// WalletErrorAccessDenied is the access_denied error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorAccessDenied = "access_denied"

	// WalletErrorVPFormatsNotSupported is the vp_formats_not_supported error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorVPFormatsNotSupported = "vp_formats_not_supported"

	// WalletErrorInvalidRequestURIMethod is the invalid_request_uri_method error of the Wallet. OpenID4VP 1.0 Section
	// 8.5.
	WalletErrorInvalidRequestURIMethod = "invalid_request_uri_method"

	// WalletErrorInvalidTransactionData is the invalid_transaction_data error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorInvalidTransactionData = "invalid_transaction_data"

	// WalletErrorWalletUnavailable is the wallet_unavailable error of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletErrorWalletUnavailable = "wallet_unavailable"

	// WalletErrorUnknown replaces an error code outside the RFC 6749 Section 4.1.2.1 character set or longer than 64
	// bytes.
	WalletErrorUnknown = "unknown_error"
)

const (
	clientIDSeparator     = ":"
	parameterResponseCode = "response_code"
	randomBytes           = 32
	keyUseEncryption      = "enc"
	keyUseSignature       = "sig"
	responseTypeVPToken   = "vp_token"
	requestURIMethodPost  = "post"
	maxRequestBodyBytes   = 65536
	maxWalletNonceBytes   = 256

	parameterClientID         = "client_id"
	parameterClientMetadata   = "client_metadata"
	parameterJWKS             = "jwks"
	parameterDCQLQuery        = "dcql_query"
	parameterNonce            = "nonce"
	parameterRequestURI       = "request_uri"
	parameterRequestURIMethod = "request_uri_method"
	parameterResponseMode     = "response_mode"
	parameterResponseType     = "response_type"
	parameterResponseURI      = "response_uri"
	parameterState            = "state"
	parameterWalletMetadata   = "wallet_metadata"
	parameterWalletNonce      = "wallet_nonce"
	parameterResponse         = "response"
	parameterVPToken          = "vp_token"
	parameterError            = "error"
	parameterErrorDescription = "error_description"
	parameterExpectedOrigins  = "expected_origins"
	parameterRequest          = "request"

	audiencePrefixOrigin = "origin:"
	schemeHTTPS          = "https"
	portHTTPS            = "443"

	// maxTrustChainIntermediates is the limit of the federation package on the Intermediate Entities of a Trust Chain.
	maxTrustChainIntermediates = 10

	// maxTrustChainStatements bounds a trust_chain header before parsing: the Entity Configuration of the subject, a
	// Subordinate Statement by each Intermediate Entity and the Trust Anchor, and the Trust Anchor Entity Configuration.
	maxTrustChainStatements = maxTrustChainIntermediates + 3

	maxKeyIDBytes                  = 128
	maxWalletErrorCodeBytes        = 64
	maxWalletErrorDescriptionBytes = 512
	maxCauseBytes                  = 256
	compactJWESegments             = 5

	claimConfirmation = "cnf"
	claimNonce        = "nonce"
	compactJWSParts   = 3
	reasonUnknown     = "openid4vp presentation failed validation"

	headerX5C          = "x5c"
	headerTrustChain   = "trust_chain"
	headerCacheControl = "Cache-Control"
	headerContentType  = "Content-Type"
	headerAllow        = "Allow"
	valueNoStore       = "no-store"
	valueAllow         = "GET, POST"
	contentTypeForm    = "application/x-www-form-urlencoded"
	valueAllowPost     = "POST"
	contentTypeJSON    = "application/json"

	errorCodeInvalidRequest = "invalid_request"
)

var (
	// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only approved algorithms of an allowlist may sign a token, which is ES256 by
	// default.
	defaultAlgorithms = []jose.SignatureAlgorithm{jose.ES256}

	// responseEncryptionValues are the JWE enc values of the response, always both. HAIP 1.0 Section 5.
	// ASVS v5.0.0-11.3.2: only approved ciphers and modes may be used, which AES-GCM is.
	responseEncryptionValues = []string{string(jose.A128GCM), string(jose.A256GCM)}

	// discardReasons are the sentinels whose text makes up Discarded.Reason, so that no presentation content is kept.
	discardReasons = []error{
		ErrPresentationTooLarge, ErrUnboundPresentation, ErrPolicy,
		sdjwtvc.ErrType, sdjwtvc.ErrMissingVCT, sdjwtvc.ErrInvalidAKAVCTs, sdjwtvc.ErrDisclosedProtectedClaim,
		sdjwtvc.ErrReservedClaim, sdjwtvc.ErrIssuerKey, sdjwtvc.ErrIssuerBinding, sdjwtvc.ErrStatus,
		sdjwtvc.ErrStatusUnchecked, sdjwtvc.ErrStatusUnresolved, sdjwtvc.ErrStatusNotAccepted, sdjwtvc.ErrHolderBinding,
		sdjwt.ErrMalformed, sdjwt.ErrInvalidDisclosure, sdjwt.ErrDuplicateDigest, sdjwt.ErrUnreferencedDisclosure,
		sdjwt.ErrClaimNameConflict, sdjwt.ErrReservedClaimName, sdjwt.ErrHashAlgorithm, sdjwt.ErrSignature,
		sdjwt.ErrIssuerKey, sdjwt.ErrType, sdjwt.ErrClaimsInvalid, sdjwt.ErrRequiredClaim, sdjwt.ErrKeyBindingRequired,
		sdjwt.ErrKeyBindingUnexpected, sdjwt.ErrKeyBindingInvalid, sdjwt.ErrHolderKey,
		x5c.ErrMissingChain, x5c.ErrMalformedChain, x5c.ErrNoAnchors, x5c.ErrChainInvalid, x5c.ErrChainOrder,
		x5c.ErrAnchorInChain, x5c.ErrSelfSignedLeaf, x5c.ErrKeyUsage, x5c.ErrRevoked,
		dcql.ErrInvalidQuery, dcql.ErrFormatMismatch, dcql.ErrTypeMismatch, dcql.ErrAuthorityMismatch,
		dcql.ErrClaimMissing, dcql.ErrClaimValueMismatch, dcql.ErrClaimSetsUnsatisfied, dcql.ErrHolderBindingRequired,
	}

	// forbiddenWalletSchemes are schemes a browser would execute or read locally instead of handing to a Wallet.
	// ASVS v5.0.0-1.2.2: only safe URL schemes are permitted, so those which a browser executes or reads locally are
	// refused.
	forbiddenWalletSchemes = []string{"javascript", "data", "vbscript", "file"}
)
