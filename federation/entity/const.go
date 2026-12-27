// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify self-contained tokens. The Trust Marks which the Entity
// signed itself are verified with asymmetric algorithms only, of which the key of its Signer decides the one in use.
var signatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
	jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87,
}

const (
	// ClientAuthenticationMaxAge is the time for which an Entity authenticates a client with the Federation Entity Keys
	// of a Trust Chain which it resolved for the client, from the time at which the resolution started, and never
	// after the ExpiresAt of that Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// ASVS v5.0.0-9.1.3: Tokens are verified with current key material of a trusted source. The keys of a client are
	// resolved again after this time, which limits the use of one that was withdrawn.
	ClientAuthenticationMaxAge = time.Minute

	// ClientAuthenticationKnownAge is the time for which an Entity keeps the Federation Entity Keys of a client after
	// the resolution which found them started. After the ClientAuthenticationMaxAge they authenticate no request, and
	// only decide whether the client is resolved again with a discovery which is kept.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	ClientAuthenticationKnownAge = 24 * time.Hour

	// ClientAuthenticationLimit is the number of clients whose Federation Entity Keys an Entity keeps at most. A
	// client whose assertion was not verified is forgotten for another, the one which was used least recently first.
	// A client whose assertion was verified is forgotten only for another such client.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The clients and the
	// assertions which are remembered are bounded.
	ClientAuthenticationLimit = 1024

	// MaxClientIdentifierLength is the number of bytes which the Entity Identifier of a client which authenticates is
	// permitted.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The identifier of an
	// unauthenticated client, which is a key of a map, is bounded.
	MaxClientIdentifierLength = 2048
)

const (
	parameterClientAssertion     = "client_assertion"
	parameterClientAssertionType = "client_assertion_type"

	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // G101: assertion type URN, not a credential.
)

const (
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A build has a time limit,
	// and a failed one is not repeated at once.
	buildTimeout    = 10 * time.Second
	buildRetryDelay = 5 * time.Second
)

// DefaultLifespan is the time between the 'iat' Claim and the 'exp' Claim of an Entity Configuration and of a
// Subordinate Statement when Config.Lifespan is zero.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
const DefaultLifespan = 24 * time.Hour

const (
	parameterJWKS       = "jwks"
	parameterJWKSURI    = "jwks_uri"
	parameterSignedJWKS = "signed_jwks_uri"
	parameterIssuer     = "issuer"
)

var issuerTypes = []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeOAuthAuthorizationServer}

const (
	memberKeys    = "keys"
	memberKeyType = "kty"
	memberCurve   = "crv"
)

var thumbprintMembers = map[string][]string{
	"RSA": {"e", memberKeyType, "n"},
	"EC":  {memberCurve, memberKeyType, "x", "y"},
	"OKP": {memberCurve, memberKeyType, "x"},
	"AKP": {"alg", memberKeyType, "pub"},
}

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

var configuredParameters = func() (names []string) {
	endpoints := (Endpoints{}).all()

	names = make([]string, 0, 2*len(endpoints)+4)

	for _, endpoint := range endpoints {
		names = append(names, endpoint.parameter, endpoint.parameter+federation.MetadataAuthMethodsSuffix)
	}

	return append(names, parameterJWKS, parameterJWKSURI, parameterSignedJWKS, federation.MetadataEndpointAuthSigningAlgValuesSupported)
}()

const (
	headerAllow         = "Allow"
	headerCacheControl  = "Cache-Control"
	headerContentType   = "Content-Type"
	headerContentLength = "Content-Length"

	cacheControlNoStore = "no-store"
	cacheControlMaxAge  = "max-age="

	mediaTypeJSON = "application/json"
	mediaTypeForm = "application/x-www-form-urlencoded"

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A request body is read up
	// to 128 KiB.
	maxFormBytes = 131072

	answerMaxAge = 60 * time.Second
)

const (
	parameterSubject       = "sub"
	parameterEntityType    = "entity_type"
	parameterIntermediate  = "intermediate"
	parameterTrustMarked   = "trust_marked"
	parameterTrustMarkType = "trust_mark_type"
)

const (
	nameConfigurationEndpoint = "Entity Configuration"
	nameFetchEndpoint         = "Subordinate Statement"
	nameListEndpoint          = "Subordinate listing"
	nameHistoricalEndpoint    = "historical keys response"
	nameSignedJWKSEndpoint    = "signed JWK Set"
)

// ClaimTrustMarkGrant is the name of the additional Claim in which a MemoryTrustMarkStorage has the identifier of the
// grant of a Trust Mark. The name is a Collision-Resistant Name of RFC 7519 in the namespace of this module, which is
// not taken for a Claim that is registered or that a federation defines. It is not 'jti': a 'jti' identifies one JWT,
// and the identifier is the same in every Trust Mark which is issued for one grant.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
const ClaimTrustMarkGrant = "https://authelia.com/provider/oauth2/federation/trust_mark_grant"

const memoryReplaySweep = time.Minute

const (
	// DefaultResolveMaxAge is the time for which a resolve response is answered from the ResolveCache when
	// ResolverConfig.MaxAge is zero.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
	DefaultResolveMaxAge = time.Hour

	// DefaultMaxDiscoveries is the number of discoveries which run at one time when ResolverConfig.MaxDiscoveries is
	// zero.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. This number of discoveries
	// runs at one time by default.
	DefaultMaxDiscoveries = 10

	// DefaultResolveMaxDuration is the time which one discovery takes at most when ResolverConfig.MaxDuration is zero.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A discovery ends after this
	// time by default.
	DefaultResolveMaxDuration = 30 * time.Second

	// MaxResolveTrustAnchors is the number of 'trust_anchor' parameters which a resolve request is permitted.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The discoveries which one
	// request can cause are bounded.
	MaxResolveTrustAnchors = 10

	// MaxResolveTrustMarks is the number of Trust Marks of one subject which a discovery validates, where a Trust Mark
	// which is repeated is counted once. The Trust Marks of a type which the Trust Anchor recognizes, which is a type
	// of its 'trust_mark_issuers' or 'trust_mark_owners' Claim, are all validated, in the order of the 'trust_marks'
	// Claim of the subject, and a subject with more of them is refused. A Trust Mark of another type is not validated
	// and is not in the resolve response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The Trust Marks of one
	// subject, each of which costs requests, are bounded.
	MaxResolveTrustMarks = 10

	// MaxResolveIdentifierLength is the number of bytes which the 'sub' parameter and each 'trust_anchor' parameter of
	// a resolve request are permitted.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The identifiers of a
	// request, which are keys of the cache, are bounded.
	MaxResolveIdentifierLength = 2048

	// MaxResolveResponseBytes is the number of bytes which a resolve response is permitted as JSON, with the metadata
	// of every Entity Type. A subject whose resolve response is larger is refused: the limit keeps the signed response
	// within the 1048576 bytes which federation.SignResolveResponse signs and federation.VerifyResolveResponse accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A subject cannot cause a
	// larger response to be signed and kept.
	MaxResolveResponseBytes = 780000

	// ResolveRetryAge is the time for which a resolve response is answered from the ResolveCache when a Trust Mark was
	// left out of it for a temporary reason: its issuer or its status was not obtained, or it is not valid yet.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	ResolveRetryAge = time.Minute

	// ResolveFailureAge is the time for which a discovery that failed is remembered for its subject and its Trust
	// Anchor, and answered without another discovery.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2, v5.0.0-16.5.2: The application stays available when an external resource fails. A subject
	// which failed is answered without another discovery for this time.
	ResolveFailureAge = 15 * time.Second

	// ResolveFailureLimit is the number of discoveries that failed which an Entity remembers at most. The one which
	// failed first is forgotten for another.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The failures which are
	// remembered are bounded.
	ResolveFailureLimit = 1024

	// MemoryResolveCacheLimit is the number of resolutions which a MemoryResolveCache keeps at most.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The number of resolutions
	// in memory is bounded.
	MemoryResolveCacheLimit = 1024

	// MemoryResolveCacheBytes is the number of bytes which a MemoryResolveCache keeps at most, where a resolution
	// counts the bytes of its resolve response as JSON and of its subject and its Trust Anchor.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The size of the resolutions
	// in memory is bounded.
	MemoryResolveCacheBytes = 64 << 20
)

const (
	parameterTrustAnchor = "trust_anchor"

	nameResolveEndpoint = "resolve response"
)

const (
	parameterTrustMark = "trust_mark"

	maxStatusBytes = 64

	nameTrustMarkEndpoint       = "Trust Mark"
	nameTrustMarkStatusEndpoint = "Trust Mark status"
	nameTrustMarkListEndpoint   = "Trust Marked Entities listing"
)

var trustMarkEndpoints = []string{
	federation.MetadataTrustMarkEndpoint, federation.MetadataTrustMarkStatusEndpoint, federation.MetadataTrustMarkListEndpoint,
}

// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The faults which are remembered
// as reported are bounded.
const reportedLimit = 1024

var markClaims = []string{"iss", "sub", "trust_mark_type", "iat", "exp", "logo_uri", "ref", "delegation"}
