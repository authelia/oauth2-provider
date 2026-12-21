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
)

const (
	// FlowSameDevice is the flow where the Wallet runs on the device of the End-User's browser and returns the
	// End-User to the Verifier. It is the default. OpenID4VP 1.0 Section 13.3, HAIP 1.0 Section 5.1.
	FlowSameDevice Flow = "same_device"

	// FlowCrossDevice is the flow where the Wallet runs on another device, typically reached through a QR code. The
	// response cannot be bound to the End-User's browser session, so session fixation is not prevented. OpenID4VP 1.0
	// Section 14.2.
	FlowCrossDevice Flow = "cross_device"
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
	clientIDSeparator     = ":"
	parameterResponseCode = "response_code"
	randomBytes           = 32
	keyAlgorithmECDH      = "ECDH-ES"
	keyUseEncryption      = "enc"
	responseTypeVPToken   = "vp_token"
	requestURIMethodPost  = "post"
	maxRequestBodyBytes   = 65536
	maxWalletNonceBytes   = 256

	parameterClientID         = "client_id"
	parameterClientMetadata   = "client_metadata"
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

	headerX5C          = "x5c"
	headerCacheControl = "Cache-Control"
	headerContentType  = "Content-Type"
	headerAllow        = "Allow"
	valueNoStore       = "no-store"
	valueAllow         = "GET, POST"
	contentTypeForm    = "application/x-www-form-urlencoded"
)

var (
	defaultAlgorithms = []jose.SignatureAlgorithm{jose.ES256}

	// responseEncryptionValues are the JWE enc values of the response, always both. HAIP 1.0 Section 5.
	responseEncryptionValues = []string{string(jose.A128GCM), string(jose.A256GCM)}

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

	// ErrResponseCode is returned when the response code of a same-device transaction is missing or wrong. OpenID4VP
	// 1.0 Section 8.2.
	ErrResponseCode = errors.New("openid4vp response code is invalid")
)
