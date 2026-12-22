// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"errors"
	"fmt"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/x5c"
)

const (
	// PrefixX509Hash identifies the Verifier by the SHA-256 hash of its leaf certificate. It is the default, and the
	// prefix HAIP 1.0 Section 5 requires for signed requests. OpenID4VP 1.0 Section 5.9.3.
	PrefixX509Hash ClientIDPrefix = "x509_hash"

	// PrefixX509SANDNS identifies the Verifier by a dNSName Subject Alternative Name of its leaf certificate. OpenID4VP
	// 1.0 Section 5.9.3.
	PrefixX509SANDNS ClientIDPrefix = "x509_san_dns"

	// PrefixRedirectURI identifies the Verifier by its Response URI. Requests with this prefix are never signed.
	// OpenID4VP 1.0 Section 5.9.3.
	PrefixRedirectURI ClientIDPrefix = "redirect_uri"

	// PrefixOpenIDFederation identifies the Verifier by its OpenID Federation 1.0 Entity Identifier. The Wallet takes
	// the Verifier metadata from the Trust Chain and ignores client_metadata. OpenID4VP 1.0 Section 5.9.3.
	PrefixOpenIDFederation ClientIDPrefix = "openid_federation"
)

const (
	// FlowSameDevice is the flow where the Wallet runs on the device of the End-User's browser and returns the
	// End-User to the Verifier. It is the default. OpenID4VP 1.0 Section 13.3, HAIP 1.0 Section 5.1.
	FlowSameDevice Flow = "same_device"

	// FlowCrossDevice is the flow where the Wallet runs on another device, typically reached through a QR code. The
	// response cannot be bound to the End-User's browser session, so session fixation is not prevented. OpenID4VP 1.0
	// Section 14.2.
	FlowCrossDevice Flow = "cross_device"

	// FlowDCAPI is the flow where the Verifier's page invokes the Wallet through the Digital Credentials API and receives
	// the response from the browser. OpenID4VP 1.0 Appendix A, HAIP 1.0 Section 5.2.
	FlowDCAPI Flow = "dc_api"
)

const (
	// StatusCreated is a transaction whose Request Object has not been fetched.
	StatusCreated Status = "created"

	// StatusRequested is a transaction whose request has been delivered and which awaits the response.
	StatusRequested Status = "requested"

	// StatusResponded is a transaction whose response has been received and validated.
	StatusResponded Status = "responded"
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
	DefaultMaxResponseBytes int64 = 1048576

	// DefaultMaxPresentationBytes is the default limit on each presentation.
	DefaultMaxPresentationBytes = 262144

	// DefaultMaxPresentations is the default limit on the presentations of one VP Token.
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
	keyAlgorithmECDH      = "ECDH-ES"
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
	defaultAlgorithms = []jose.SignatureAlgorithm{jose.ES256}

	// responseEncryptionValues are the JWE enc values of the response, always both. HAIP 1.0 Section 5.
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
	forbiddenWalletSchemes = []string{"javascript", "data", "vbscript", "file"}
)

var (
	// ErrClientIdentity is returned when the Verifier's Client Identity cannot produce a Client Identifier a Wallet
	// would accept. OpenID4VP 1.0 Section 5.9.3, HAIP 1.0 Section 5.
	ErrClientIdentity = errors.New("openid4vp client identity is invalid")

	// ErrInvalidConfig is returned when the Verifier's configuration is incomplete or invalid.
	ErrInvalidConfig = errors.New("openid4vp verifier configuration is invalid")

	// ErrInvalidParams is returned when the parameters of a new transaction are invalid or not permitted by the
	// configuration.
	ErrInvalidParams = errors.New("openid4vp transaction parameters are invalid")

	// ErrTransactionConflict is returned by Storage when a new transaction shares an identifier with a stored one.
	ErrTransactionConflict = errors.New("openid4vp transaction conflicts with a stored transaction")

	// ErrTransactionState is returned by Storage when a transaction is not in the state an operation requires.
	ErrTransactionState = errors.New("openid4vp transaction is not in the required state")

	// ErrTransactionNotFound is returned when a transaction is unknown or expired.
	ErrTransactionNotFound = fmt.Errorf("openid4vp transaction is not found: %w", *oauth2.ErrNotFound)

	// ErrRequestObject is returned by HandleRequestObject when the request to the Request URI endpoint is refused.
	// OpenID4VP 1.0 Section 5.10.
	ErrRequestObject = errors.New("openid4vp request object request is invalid")

	// ErrWalletCapabilities is returned by HandleRequestObject when the posted wallet_metadata rules out the request.
	// OpenID4VP 1.0 Section 5.10.
	ErrWalletCapabilities = errors.New("openid4vp wallet capabilities do not support the request")

	// ErrVPTokenFormat rejects a VP Token which is not a JSON object of non-empty arrays of strings keyed by Credential
	// Query ids, holds more than one presentation for a Credential Query without multiple, or exceeds
	// Config.MaxPresentations. OpenID4VP 1.0 Section 8.1 and Section 8.6 step 1.
	ErrVPTokenFormat = errors.New("openid4vp vp token is malformed")

	// ErrNonceMismatch rejects a response in which a Key Binding JWT carries a nonce other than the transaction's.
	// OpenID4VP 1.0 Section 14.1.2.
	ErrNonceMismatch = errors.New("openid4vp presentation is not bound to the transaction nonce")

	// ErrPresentationTooLarge discards a presentation longer than Config.MaxPresentationBytes.
	ErrPresentationTooLarge = errors.New("openid4vp presentation exceeds the size limit")

	// ErrUnboundPresentation discards a presentation of a credential carrying cnf without a Key Binding JWT. HAIP 1.0
	// Section 6.1.1.1.
	ErrUnboundPresentation = errors.New("openid4vp presentation of a holder-bound credential has no key binding")

	// ErrPolicy discards a presentation the PresentationPolicy refused. OpenID4VP 1.0 Section 8.6 step 2.e.
	ErrPolicy = errors.New("openid4vp presentation was refused by the presentation policy")

	// ErrResponse is returned by HandleResponse when a response is refused. OpenID4VP 1.0 Section 8.2.
	ErrResponse = errors.New("openid4vp response is invalid")

	// ErrTransactionPending is returned by Complete before the response of the transaction has arrived.
	ErrTransactionPending = errors.New("openid4vp transaction has no response yet")

	// ErrResponseCode is returned when the response code of a same-device transaction is missing or wrong. OpenID4VP
	// 1.0 Section 8.2.
	ErrResponseCode = errors.New("openid4vp response code is invalid")
)

var (
	// The reasons a response is refused. Their text is stored as Outcome.Rejected, so none carries a request value.
	errResponseRequest    = fmt.Errorf("%w: the http request is refused", ErrResponse)
	errResponseMalformed  = fmt.Errorf("%w: the response is malformed", ErrResponse)
	errResponseNotFound   = fmt.Errorf("%w: the response matches no transaction", ErrResponse)
	errResponseStatus     = fmt.Errorf("%w: the transaction does not await a response", ErrResponse)
	errResponseMode       = fmt.Errorf("%w: the response does not use the response mode of the transaction", ErrResponse)
	errResponseDecryption = fmt.Errorf("%w: the response could not be decrypted", ErrResponse)
	errResponseState      = fmt.Errorf("%w: the state is missing or does not match", ErrResponse)
	errResponseStored     = fmt.Errorf("%w: another response was stored first", ErrResponse)
)

var (
	errNilKey                = errors.New("openid4vp key is nil")
	errDecryptionKeyProvider = errors.New("openid4vp response decryption key provider failed")
	errNoDecryptionKey       = errors.New("openid4vp response decryption key is unknown")
	errInvalidDecryptionKey  = errors.New("openid4vp response decryption key is not a private key with the kid of the response")
	errDecryptionKeyUsage    = errors.New("openid4vp response decryption key is not an ecdh-es encryption key")
)

// responseMembers are the response parameters of a decrypted payload, each allowed at most once. RFC 6749 Section 3.1.
var responseMembers = []string{parameterVPToken, parameterState, parameterError, parameterErrorDescription}

var _ clock.Clock = instant{}
