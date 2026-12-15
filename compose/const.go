// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"errors"
	"time"

	"authelia.com/provider/oauth2"
)

const minimumClientRegistrationSecretLength = 32

const (
	fapi1BaselineDocument = "FAPI 1.0 Baseline"
	fapi1AdvancedDocument = "FAPI 1.0 Advanced"

	fapi1SectionAuthorizationServer = "5.2.2"
	fapi1SectionProtectedResources  = "6.2.1"
	fapi1SectionAlgorithms          = "8.6"
	fapi1SectionEncryption          = "8.6.1"
)

const (
	fapi2SectionGeneral               = "5.3.2.1"
	fapi2SectionAuthorizationEndpoint = "5.3.2.2"
	fapi2SectionResourceServer        = "5.3.4"
	fapi2SectionCryptography          = "5.4.1"

	fapi2MaximumAuthorizeCodeLifespan = oauth2.FAPI2SecurityProfileMaximumAuthorizeCodeLifespan
	fapi2MaximumPushedAuthorizeLife   = 10 * time.Minute
	fapi2MinimumClockSkew             = oauth2.FAPI2SecurityProfileMinimumClockSkew
	fapi2MaximumClockSkew             = oauth2.FAPI2SecurityProfileMaximumClockSkew
	fapi2MaximumNonceLength           = 64
)

const (
	// FAPI2MessageSigningRequests is signed authorization requests.
	//
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.3
	FAPI2MessageSigningRequests FAPI2MessageSigningParts = 1 << iota

	// FAPI2MessageSigningResponses is signed authorization responses.
	//
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.4
	FAPI2MessageSigningResponses

	// FAPI2MessageSigningIntrospection is signed introspection responses, and the restriction of the introspection
	// endpoint to resource servers which comes with them.
	//
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.5
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-6.2
	FAPI2MessageSigningIntrospection

	// FAPI2MessageSigningAll is every part of FAPI 2.0 Message Signing.
	FAPI2MessageSigningAll = FAPI2MessageSigningRequests | FAPI2MessageSigningResponses | FAPI2MessageSigningIntrospection
)

const fapi2MaximumRequestObjectLifetime = 60 * time.Minute

const (
	fapiCIBADocument                     = "FAPI-CIBA Profile"
	fapiCIBASectionAuthorizationServer   = "4.1.1"
	fapiCIBASectionTLSAndJOSE            = "5.6"
	fapiCIBAMaximumSignedRequestLifetime = 60 * time.Minute
)

const (
	oauth21Document = "OAuth 2.1"

	oauth21SectionCommunicationSecurity = "1.5"
	oauth21SectionClientAuthentication  = "2.4"
	oauth21SectionClientSecret          = "2.4.1"
	oauth21SectionAuthorizationRequest  = "4.1.1"
	oauth21SectionAuthorizationResponse = "4.1.2"
	oauth21SectionAuthorizationError    = "4.1.2.1"
	oauth21SectionBearerTokenRequests   = "5.1"
	oauth21SectionPKCEPlain             = "7.5.2"
	oauth21SectionCredentialsGuessing   = "7.7"
	oauth21SectionBrowserRefreshTokens  = "9.3.2"
	oauth21SectionDifferences           = "10"
	oauth21SectionImplicitGrant         = "10.1"
	oauth21SectionRedirectURIParameter  = "10.2"

	oauth21MaximumAuthorizeCodeLifespan   = 10 * time.Minute
	oauth21DefaultRefreshTokenMaxLifespan = 30 * 24 * time.Hour
	oauth21MinimumTokenEntropy            = 22
)

// ErrJWTSecuredAuthorizeResponseModeIssuer is returned by ValidateJWTSecuredAuthorizeResponseMode when the JWT Secured
// Authorization Response Mode is enabled without an issuer.
var ErrJWTSecuredAuthorizeResponseModeIssuer = errors.New("oauth2: the JWT Secured Authorization Response Mode requires an issuer: set Issuer")

// ErrHandlerOrder is wrapped by every error ValidateHandlerOrder returns.
var ErrHandlerOrder = errors.New("oauth2: handlers are registered in an order which does not work")

var fapiCIBAResponseEncryptionTargets = []oauth2.ResponseEncryptionTarget{
	oauth2.ResponseEncryptionTargetIDToken,
	oauth2.ResponseEncryptionTargetUserInfo,
	oauth2.ResponseEncryptionTargetAuthorization,
	oauth2.ResponseEncryptionTargetIntrospection,
	oauth2.ResponseEncryptionTargetAccessToken,
}

var oauth21RefreshTokenIssuingGrants = []oauth2.GrantType{
	oauth2.GrantTypeAuthorizationCode,
	oauth2.GrantTypeDeviceCode,
	oauth2.GrantTypeCIBA,
	oauth2.GrantTypePassword,
	oauth2.GrantTypeTokenExchange,
}
