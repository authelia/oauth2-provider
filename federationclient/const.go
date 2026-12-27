// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"reflect"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
)

const (
	// DefaultMaxConcurrentResolutions is the default value of Config.MaxConcurrentResolutions.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxConcurrentResolutions = 16

	// DefaultMaxConcurrentResolutionsPerDomain is the default value of Config.MaxConcurrentResolutionsPerDomain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxConcurrentResolutionsPerDomain = 4

	// DefaultRequestObjectLifespan is the default value of Config.RequestObjectLifespan.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	DefaultRequestObjectLifespan = 5 * time.Minute

	// MaxKeptProviders is the number of OpenID Providers which a Client keeps in memory at most. When one more is
	// resolved, the one which was used least recently is removed, and is resolved again when it is used.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxKeptProviders = 1024

	// MaxRequestObjectLifespan is the largest value of Config.RequestObjectLifespan.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	MaxRequestObjectLifespan = time.Hour
)

const maxEntityIDBytes = 2048

const (
	registrationLifespan = 24 * time.Hour

	// An OpenID Provider resolves the Relying Party before it answers.
	registrationTimeout = 30 * time.Second

	configurationTimeout = 10 * time.Second

	maxRegistrationResponseBytes = 1 << 20
	maxRegistrationErrorBytes    = 4096
	maxErrorCodeBytes            = 64
	maxErrorDescriptionBytes     = 256

	registrationTypeExplicit = "explicit"

	parameterRegistrationTypes = "client_registration_types"

	mediaTypeJSON = "application/json"
)

// See: https://www.rfc-editor.org/rfc/rfc7518#section-6
var secretKeyMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// assignedParameters are the parameters of a registration which only an OpenID Provider assigns.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1
// See: https://www.rfc-editor.org/rfc/rfc7592#section-3
var assignedParameters = []string{
	consts.ClientRegistrationResponseClientID,
	consts.ClientRegistrationResponseClientSecret,
	consts.ClientRegistrationResponseClientIDIssuedAt,
	consts.ClientRegistrationResponseClientSecretExpiresAt,
	consts.ClientRegistrationResponseRegistrationAccessToken,
	consts.ClientRegistrationResponseRegistrationClientURI,
}

// registrationDefaults are the values which a metadata parameter that is absent has by its specification.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
var registrationDefaults = map[string]any{
	consts.ClientMetadataGrantTypes:                        []any{consts.GrantTypeAuthorizationCode},
	consts.ClientMetadataResponseTypes:                     []any{consts.ResponseTypeAuthorizationCodeFlow},
	consts.ClientMetadataApplicationType:                   consts.ApplicationTypeWeb,
	consts.ClientMetadataTokenEndpointAuthMethod:           consts.ClientAuthMethodClientSecretBasic,
	consts.ClientMetadataIDTokenSignedResponseAlg:          string(jose.RS256),
	consts.ClientMetadataAuthorizationSignedResponseAlg:    string(jose.RS256),
	consts.ClientMetadataIntrospectionSignedResponseAlg:    string(jose.RS256),
	consts.ClientMetadataIDTokenEncryptedResponseEnc:       string(jose.A128CBC_HS256),
	consts.ClientMetadataUserinfoEncryptedResponseEnc:      string(jose.A128CBC_HS256),
	consts.ClientMetadataRequestObjectEncryptionEnc:        string(jose.A128CBC_HS256),
	consts.ClientMetadataAuthorizationEncryptedResponseEnc: string(jose.A128CBC_HS256),
	consts.ClientMetadataIntrospectionEncryptedResponseEnc: string(jose.A128CBC_HS256),
	consts.ClientMetadataAccessTokenEncryptedResponseEnc:   string(jose.A128CBC_HS256),
	"require_auth_time":                                    false,
	"require_signed_request_object":                        false,
	"require_pushed_authorization_requests":                false,
	"tls_client_certificate_bound_access_tokens":           false,
	"dpop_bound_access_tokens":                             false,
	"backchannel_logout_session_required":                  false,
	"frontchannel_logout_session_required":                 false,
	consts.ClientMetadataBackChannelUserCodeParameter:      false,
}

const (
	clientAssertionLifespan = time.Minute

	tokenIDBytes = 32

	parameterTrustChain     = "trust_chain"
	parameterPeerTrustChain = "peer_trust_chain"

	keyOperationSign = "sign"
)

var refusedTypes = []reflect.Type{reflect.TypeFor[time.Duration](), reflect.TypeFor[time.Time]()}

// The name 'client_id' is refused in another case.
var refusedParameters = []string{
	consts.ClaimIssuer,
	consts.ClaimSubject,
	consts.ClaimAudience,
	consts.ClaimJWTID,
	consts.ClaimIssuedAt,
	consts.ClaimExpirationTime,
	consts.FormParameterClientID,
	consts.FormParameterClientSecret,
	consts.FormParameterClientAssertion,
	consts.FormParameterClientAssertionType,
	consts.FormParameterRequest,
	consts.FormParameterRequestURI,
	parameterTrustChain,
}

const (
	storageTimeout = 10 * time.Second
	reportTimeout  = 10 * time.Second
	signerTimeout  = 10 * time.Second

	// The time from the start of a resolution after which a Trust Chain which is usable is returned in its place.
	resolutionPatience = 2 * time.Second

	maxResolutions = 4

	memoryLifespan = 30 * time.Second
	memoryLimit    = 1024
)

// MemoryStorageLimit is the number of registrations which the Storage of NewMemoryStorage keeps at most.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
const MemoryStorageLimit = 1024
