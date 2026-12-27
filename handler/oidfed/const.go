// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

var fallbackScopeStrategies = []oauth2.ScopeStrategy{
	oauth2.ExactScopeStrategy,
	oauth2.HierarchicScopeStrategy,
	oauth2.WildcardScopeStrategy,
}

// secretAuthMethods are those which need no more than the digest of the client secret.
var secretAuthMethods = []string{consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretPost}

const unknownKeyInterval = time.Minute

const (
	evidenceLifespan    = 24 * time.Hour
	absentLifespan      = time.Minute
	unavailableLifespan = 30 * time.Second
	staleLifespan       = time.Hour
	refusalLifespan     = 30 * time.Second

	memorySize       = 16384
	memoryDomainSize = 1024

	refusalsSize       = 1024
	refusalsDomainSize = 64
)

const (
	memberRegistrationTypes = "client_registration_types"
	memberSuffixAlgorithm   = "_alg"

	maxSignedJWKSBytes = 262144
)

var (
	responseMembers = []string{
		consts.ClientRegistrationResponseClientID,
		consts.ClientRegistrationResponseClientSecret,
		consts.ClientRegistrationResponseClientIDIssuedAt,
		consts.ClientRegistrationResponseClientSecretExpiresAt,
		consts.ClientRegistrationResponseRegistrationAccessToken,
		consts.ClientRegistrationResponseRegistrationClientURI,
	}

	knownMembers = buildKnownMembers()

	secretKeyWrapAlgorithms = []string{"dir", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW"}
)

const storeAttempts = 4

// DefaultMaxBodyBytes is the default largest body of an Explicit Registration request.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
const DefaultMaxBodyBytes = 262144

const (
	headerAllow         = "Allow"
	headerCacheControl  = "Cache-Control"
	headerContentLength = "Content-Length"

	cacheControlNoStore = "no-store"

	// The value has 256 bits, and bcrypt takes 72 bytes.
	secretLength = 43

	redactedClientSecret = "oidfed.GeneratedClientSecret{[redacted]}"
)

// informationalMembers are the informational metadata parameters which are not members of the
// oauth2.ClientRegistrationMetadata.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.2
var informationalMembers = []string{
	consts.DiscoveryOrganizationName,
	consts.DiscoveryDisplayName,
	consts.DiscoveryDescription,
	consts.DiscoveryKeywords,
	consts.DiscoveryInformationURI,
	consts.DiscoveryOrganizationURI,
}

// responseDefaults are the metadata parameters which have a default value that a client without them has at this
// authorization server, some only in the presence of another one.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
var responseDefaults = []struct {
	name  string
	value any
	with  string
}{
	{consts.ClientMetadataApplicationType, consts.ApplicationTypeWeb, ""},
	{consts.ClientMetadataIDTokenSignedResponseAlg, string(jose.RS256), ""},
	{"require_auth_time", false, ""},
	{"require_signed_request_object", false, ""},
	{"require_pushed_authorization_requests", false, ""},
	{"tls_client_certificate_bound_access_tokens", false, ""},
	{"dpop_bound_access_tokens", false, ""},
	{"backchannel_logout_session_required", false, consts.ClientMetadataBackChannelLogoutURI},
	{"frontchannel_logout_session_required", false, consts.ClientMetadataFrontChannelLogoutURI},
	{consts.ClientMetadataIDTokenEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataIDTokenEncryptedResponseAlg},
	{consts.ClientMetadataUserinfoEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataUserinfoEncryptedResponseAlg},
	{consts.ClientMetadataAuthorizationEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataAuthorizationEncryptedResponseAlg},
	{consts.ClientMetadataIntrospectionEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataIntrospectionEncryptedResponseAlg},
	{consts.ClientMetadataAccessTokenEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataAccessTokenEncryptedResponseAlg},
}

const (
	// DefaultMaxLifespan is the default upper bound on the lifetime of a registration.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	DefaultMaxLifespan = 24 * time.Hour

	// DefaultResolutionTimeout is the default time one resolution may take.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultResolutionTimeout = 15 * time.Second

	// DefaultMaxConcurrentResolutions is the default number of resolutions in progress at once.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxConcurrentResolutions = 16

	// DefaultMaxConcurrentResolutionsPerDomain is the default number of resolutions in progress at once for one
	// registrable domain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxConcurrentResolutionsPerDomain = 4

	// DefaultResolutionRatePerDomain is the default number of resolutions started per second for one registrable
	// domain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultResolutionRatePerDomain = 10

	// DefaultResolutionBurstPerDomain is the default number of resolutions which may be started at once for one
	// registrable domain before DefaultResolutionRatePerDomain applies.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultResolutionBurstPerDomain = 20

	// DefaultMaxRegistrationsPerDomain is the default number of registrations stored for one registrable domain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxRegistrationsPerDomain = 100

	// DefaultMaxTrustMarks is the default number of Trust Marks of one entity which are validated.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxTrustMarks = 10

	pruneInterval = 5 * time.Minute
	waitGrace     = time.Second

	hintEntity   = "The client identifier is the Entity Identifier of an entity which could not be registered as a client."
	hintRegister = "The client has no registration which is valid. It has to register again through OpenID Federation Explicit Registration."
)

// DefaultTokenEndpointAuthMethods is the default value of Config.TokenEndpointAuthMethods.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
var DefaultTokenEndpointAuthMethods = []string{
	consts.ClientAuthMethodPrivateKeyJWT,
	consts.ClientAuthMethodSelfSignedTLSClientAuth,
}

const (
	reasonRemembered = "this was determined by an earlier request"
	reasonRequired   = "the request has no valid Trust Chain"
)
