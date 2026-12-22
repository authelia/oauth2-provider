// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

// The values of the 'typ' header parameter.
const (
	// TypeEntityStatement is the 'typ' of an Entity Statement.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3
	TypeEntityStatement = "entity-statement+jwt"

	// TypeTrustMark is the 'typ' of a Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7
	TypeTrustMark = "trust-mark+jwt"

	// TypeTrustMarkDelegation is the 'typ' of a Trust Mark delegation.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	TypeTrustMarkDelegation = "trust-mark-delegation+jwt"

	// TypeResolveResponse is the 'typ' of a resolve response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	TypeResolveResponse = "resolve-response+jwt"

	// TypeJWKSet is the 'typ' of a signed JWK Set.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	TypeJWKSet = "jwk-set+jwt"

	// TypeTrustMarkStatusResponse is the 'typ' of a Trust Mark status response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	TypeTrustMarkStatusResponse = "trust-mark-status-response+jwt"

	// TypeExplicitRegistrationResponse is the 'typ' of an explicit registration response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	TypeExplicitRegistrationResponse = "explicit-registration-response+jwt"
)

// The media types.
const (
	// MediaTypeEntityStatement is the media type of an Entity Statement.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.1
	MediaTypeEntityStatement = "application/" + TypeEntityStatement

	// MediaTypeTrustMark is the media type of a Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.2
	MediaTypeTrustMark = "application/" + TypeTrustMark

	// MediaTypeResolveResponse is the media type of a resolve response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.3
	MediaTypeResolveResponse = "application/" + TypeResolveResponse

	// MediaTypeTrustChain is the media type of a JSON array which represents a Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.4
	MediaTypeTrustChain = "application/trust-chain+json"

	// MediaTypeTrustMarkDelegation is the media type of a Trust Mark delegation.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.5
	MediaTypeTrustMarkDelegation = "application/" + TypeTrustMarkDelegation

	// MediaTypeJWKSet is the media type of a signed JWK Set.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.6
	MediaTypeJWKSet = "application/" + TypeJWKSet

	// MediaTypeTrustMarkStatusResponse is the media type of a Trust Mark status response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.7
	MediaTypeTrustMarkStatusResponse = "application/" + TypeTrustMarkStatusResponse

	// MediaTypeExplicitRegistrationResponse is the media type of an explicit registration response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-15.8
	MediaTypeExplicitRegistrationResponse = "application/" + TypeExplicitRegistrationResponse
)

// The Entity Type Identifiers.
const (
	// EntityTypeFederationEntity is the Entity Type Identifier of a Federation Entity.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	EntityTypeFederationEntity = "federation_entity"

	// EntityTypeOpenIDRelyingParty is the Entity Type Identifier of an OpenID Connect Relying Party.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.2
	EntityTypeOpenIDRelyingParty = "openid_relying_party"

	// EntityTypeOpenIDProvider is the Entity Type Identifier of an OpenID Provider.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	EntityTypeOpenIDProvider = "openid_provider"

	// EntityTypeOAuthAuthorizationServer is the Entity Type Identifier of an OAuth authorization server.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.4
	EntityTypeOAuthAuthorizationServer = "oauth_authorization_server"

	// EntityTypeOAuthClient is the Entity Type Identifier of an OAuth client.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.5
	EntityTypeOAuthClient = "oauth_client"

	// EntityTypeOAuthResource is the Entity Type Identifier of an OAuth protected resource.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.6
	EntityTypeOAuthResource = "oauth_resource"
)

// The Entity Type Identifiers of the OpenID Federation for Wallet Architectures 1.0 draft, which is not final. No
// role of this module uses them by default: the application names the Entity Types it trusts.
const (
	// EntityTypeOpenIDWalletProvider is the Entity Type Identifier of a Wallet Provider.
	//
	// See: https://openid.net/specs/openid-federation-wallet-1_0.html#section-6.1
	EntityTypeOpenIDWalletProvider = "openid_wallet_provider"

	// EntityTypeOpenIDCredentialIssuer is the Entity Type Identifier of an OpenID4VCI Credential Issuer.
	//
	// See: https://openid.net/specs/openid-federation-wallet-1_0.html#section-6.3
	EntityTypeOpenIDCredentialIssuer = "openid_credential_issuer" //nolint:gosec // G101: an Entity Type Identifier, not a credential.

	// EntityTypeOpenIDCredentialVerifier is the Entity Type Identifier of an OpenID4VP Verifier.
	//
	// See: https://openid.net/specs/openid-federation-wallet-1_0.html#section-6.4
	EntityTypeOpenIDCredentialVerifier = "openid_credential_verifier" //nolint:gosec // G101: an Entity Type Identifier, not a credential.
)

// The values of the 'status' Claim of a Trust Mark status response.
const (
	// StatusActive is the status of a Trust Mark which is active.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	StatusActive = "active"

	// StatusExpired is the status of a Trust Mark which has expired.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	StatusExpired = "expired"

	// StatusRevoked is the status of a Trust Mark which was revoked.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	StatusRevoked = "revoked"

	// StatusInvalid is the status of a Trust Mark whose signature validation failed or in which another error was
	// detected.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	StatusInvalid = "invalid"
)

// The values of the 'reason' member of the 'revoked' member of a historical key.
const (
	// ReasonUnspecified is the reason of a revocation for a general or unspecified reason.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.3
	ReasonUnspecified = "unspecified"

	// ReasonCompromised is the reason of a revocation of a key whose private key is believed to have been compromised.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.3
	ReasonCompromised = "compromised"

	// ReasonSuperseded is the reason of a revocation of a key which is no longer active.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.3
	ReasonSuperseded = "superseded"
)

// WellKnownPath is the path which is concatenated to an Entity Identifier to locate its Entity Configuration.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
const WellKnownPath = "/.well-known/openid-federation"

const (
	headerAlgorithm = "alg"
	headerType      = "typ"
	headerKeyID     = "kid"
	headerJWK       = "jwk"
	headerCritical  = "crit"
	headerBase64    = "b64"
)

const algorithmNone = "none"

const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
)

const mediaTypeApplication = "application/"

const (
	headerAccept      = "Accept"
	headerContentType = "Content-Type"
)

// The names of the metadata parameters of the Entity Type 'federation_entity'.
const (
	// MetadataFetchEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the fetch
	// endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataFetchEndpoint = "federation_fetch_endpoint"

	// MetadataListEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the list
	// endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataListEndpoint = "federation_list_endpoint"

	// MetadataResolveEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the resolve
	// endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataResolveEndpoint = "federation_resolve_endpoint"

	// MetadataTrustMarkStatusEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the
	// Trust Mark status endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataTrustMarkStatusEndpoint = "federation_trust_mark_status_endpoint"

	// MetadataTrustMarkListEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the
	// Trust Marked Entities listing endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataTrustMarkListEndpoint = "federation_trust_mark_list_endpoint"

	// MetadataTrustMarkEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the Trust
	// Mark endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataTrustMarkEndpoint = "federation_trust_mark_endpoint"

	// MetadataHistoricalKeysEndpoint is the name of the 'federation_entity' metadata parameter with the URL of the
	// federation historical keys endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataHistoricalKeysEndpoint = "federation_historical_keys_endpoint"

	// MetadataEndpointAuthSigningAlgValuesSupported is the name of the 'federation_entity' metadata parameter with
	// the JWS algorithms which sign a client authentication JWT of the private_key_jwt method at a federation
	// endpoint. The value 'none' is never one of them.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	MetadataEndpointAuthSigningAlgValuesSupported = "endpoint_auth_signing_alg_values_supported"

	// MetadataAuthMethodsSuffix follows the name of the metadata parameter of a federation endpoint in the name of
	// the metadata parameter with the client authentication methods of that endpoint, such as
	// 'federation_fetch_endpoint_auth_methods'. The methods are 'none' alone when the parameter is absent.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
	MetadataAuthMethodsSuffix = "_auth_methods"

	// EndpointAuthMethodNone is the client authentication method of a federation endpoint which is requested without
	// client authentication.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
	EndpointAuthMethodNone = "none"

	// EndpointAuthMethodPrivateKeyJWT is the client authentication method of a federation endpoint which is requested
	// with a client authentication JWT that the Federation Entity Key of the client signs.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	EndpointAuthMethodPrivateKeyJWT = "private_key_jwt"
)

const (
	mediaTypeJSON = "application/json"
	mediaTypeForm = "application/x-www-form-urlencoded"
)

const (
	parameterEntityType          = "entity_type"
	parameterTrustMarked         = "trust_marked"
	parameterIntermediate        = "intermediate"
	parameterClientAssertion     = "client_assertion"
	parameterClientAssertionType = "client_assertion_type"
	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // G101: assertion type URN, not a credential.
)

const (
	errorMemberCode        = "error"
	errorMemberDescription = "error_description"
)

const (
	claimJWTID          = "jti"
	typeClientAssertion = "JWT"
)

const (
	suffixJWT               = "+jwt"
	restrictedNameSymbols   = "!#$&-^_.+"
	maxRestrictedNameLength = 127
)

const (
	errorCodeLimit           = 64
	errorDescriptionLimit    = 256
	maxErrorBodyBytes        = 4096
	maxClientAssertionLength = 16384
	maxAssertionIDLength     = 256
	assertionIDBytes         = 32
	assertionRunLength       = 16
	nameClientAssertion      = "client assertion"
	nameEndpointClient       = "endpoint client"
)

const (
	headerTrustChain     = "trust_chain"
	headerPeerTrustChain = "peer_trust_chain"
)

const (
	claimIssuer                 = "iss"
	claimSubject                = "sub"
	claimIssuedAt               = "iat"
	claimExpiresAt              = "exp"
	claimJWKS                   = "jwks"
	claimMetadata               = "metadata"
	claimCritical               = "crit"
	claimAuthorityHints         = "authority_hints"
	claimTrustAnchorHints       = "trust_anchor_hints"
	claimTrustMarks             = "trust_marks"
	claimTrustMarkIssuers       = "trust_mark_issuers"
	claimTrustMarkOwners        = "trust_mark_owners"
	claimConstraints            = "constraints"
	claimMetadataPolicy         = "metadata_policy"
	claimMetadataPolicyCritical = "metadata_policy_crit"
	claimSourceEndpoint         = "source_endpoint"
	claimAudience               = "aud"
	claimTrustAnchor            = "trust_anchor"
	claimTrustMarkType          = "trust_mark_type"
	claimTrustMark              = "trust_mark"
	claimLogoURI                = "logo_uri"
	claimReference              = "ref"
	claimDelegation             = "delegation"
	claimNotBefore              = "nbf"
	claimTrustChain             = "trust_chain"
	claimStatus                 = "status"
	claimRevoked                = "revoked"
	claimRevokedAt              = "revoked_at"
	claimReason                 = "reason"
)

const (
	constraintMaxPathLength      = "max_path_length"
	constraintNamingConstraints  = "naming_constraints"
	constraintAllowedEntityTypes = "allowed_entity_types"
	constraintPermitted          = "permitted"
	constraintExcluded           = "excluded"
)

const (
	constraintNamePeriod  = "."
	constraintHostPort    = ":"
	constraintHexadecimal = "0x"
	constraintNameLimit   = 253
	constraintLabelLimit  = 63
)

const (
	operatorValue      = "value"
	operatorAdd        = "add"
	operatorDefault    = "default"
	operatorOneOf      = "one_of"
	operatorSubsetOf   = "subset_of"
	operatorSupersetOf = "superset_of"
	operatorEssential  = "essential"
)

const jsonNull = "null"

const (
	parameterScope  = "scope"
	scopeSeparator  = " "
	policyNameLimit = 64
)

const (
	reasonNotValid   = "is not valid"
	reasonNotMerged  = "could not be merged"
	reasonNotApplied = "could not be applied"
)

const (
	jwkSetKeys    = "keys"
	jwkKeyType    = "kty"
	jwkKeyID      = "kid"
	keyTypeRSA    = "RSA"
	keyTypeEC     = "EC"
	keyTypeOKP    = "OKP"
	keyTypeAKP    = "AKP"
	keyTypeOctets = "oct"
)

const (
	jwkUse           = "use"
	jwkKeyOperations = "key_ops"
	jwkAlgorithm     = "alg"
)

const (
	maxKeysJWTLength         = 262144
	maxResolveResponseLength = 1048576
)

const (
	nameSignedJWKS      = "signed JWK Set"
	nameHistoricalKeys  = "historical keys JWT"
	nameResolveResponse = "resolve response"
	nameStatusResponse  = "Trust Mark status response"
	nameTrustMark       = "Trust Mark"
)
