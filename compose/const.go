// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"time"

	"authelia.com/provider/oauth2"
)

// ASVS v5.0.0-11.2.3: cryptography needs at least 128 bits of security, and 32 bytes have 256.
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

	// ASVS v5.0.0-10.4.3: an authorization code may last at most 10 minutes for Levels 1 and 2.
	oauth21MaximumAuthorizeCodeLifespan = 10 * time.Minute
	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration, which is this long by default under OAuth 2.1.
	oauth21DefaultRefreshTokenMaxLifespan = 30 * 24 * time.Hour
	// ASVS v5.0.0-11.5.1: non-guessable values need at least 128 bits of entropy, which 22 alphanumeric characters
	// have.
	oauth21MinimumTokenEntropy = 22
)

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
