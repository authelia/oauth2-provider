// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"authelia.com/provider/jose"
)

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
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The error bodies, codes,
	// assertions and identifiers which another Entity sends are each bounded.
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
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A signed key set and a
	// resolve response are refused above these sizes before they are parsed.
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

// MemoryStatementCacheLimit is the number of Entity Statements which the StatementCache of NewMemoryStatementCache
// keeps at most.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The cache does not grow beyond
// this number of statements, whatever other Entities publish.
const MemoryStatementCacheLimit = 1024

const (
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. This bounds the statements
	// of one Trust Chain which are parsed and whose signatures are verified.
	maxChainIntermediates = 10

	chainStatementsWithoutIntermediates = 3

	maxChainStatements = maxChainIntermediates + chainStatementsWithoutIntermediates

	maxStatementBytesLimit = 1 << 32

	jwkUseSignature    = "sig"
	jwkOperationVerify = "verify"
)

const (
	// DefaultEndpointClientAssertionLifespan is the time between the 'iat' Claim and the 'exp' Claim of the client
	// authentication JWT which an EndpointClient signs.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// ASVS v5.0.0-13.2.1: Communication between backend components is authenticated with short-term tokens and not with
	// static secrets. A client assertion lives for one minute by default.
	DefaultEndpointClientAssertionLifespan = time.Minute

	// MaxEndpointClientAssertionLifespan is the longest time between the current time and the 'exp' Claim of a client
	// authentication JWT which NewEndpointClientAssertion signs and VerifyEndpointClientAssertion accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// ASVS v5.0.0-13.2.1: Communication between backend components is authenticated with short-term tokens. No client
	// assertion is signed or accepted for longer than five minutes.
	MaxEndpointClientAssertionLifespan = 5 * time.Minute

	// DefaultMaxListEntries is the default number of the Entity Identifiers of the largest list which an EndpointClient
	// accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The list of another Entity
	// is refused above this number of entries by default.
	DefaultMaxListEntries = 10000
)

var (
	listParameters    = []string{parameterEntityType, parameterTrustMarked, claimTrustMarkType, parameterIntermediate}
	resolveParameters = []string{claimSubject, claimTrustAnchor, parameterEntityType}
	statusParameters  = []string{claimTrustMark}
	markParameters    = []string{claimTrustMarkType, claimSubject}

	endpointErrors = []*Error{
		ErrNotFound, ErrInvalidSubject, ErrInvalidIssuer, ErrInvalidTrustAnchor, ErrInvalidTrustChain, ErrInvalidMetadata, ErrUnsupportedParameter,
	}

	kindClientAssertion = tokenKind{nameClientAssertion, typeClientAssertion, maxClientAssertionLength, ErrInvalidClient}
)

const (
	// DefaultFetchTimeout is the default time which a request of an HTTPFetcher and the reading of its response is
	// permitted to take.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A remote Entity holds a
	// request for five seconds at most by default.
	DefaultFetchTimeout = 5 * time.Second

	// DefaultMaxBodyBytes is the default size of the largest response body which an HTTPFetcher accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A response body is read up
	// to 64 KiB by default.
	DefaultMaxBodyBytes int64 = 65536
)

var fetchParameters = []string{claimSubject}

var endpointParameters = map[string][]string{
	MetadataFetchEndpoint:           fetchParameters,
	MetadataListEndpoint:            listParameters,
	MetadataResolveEndpoint:         resolveParameters,
	MetadataTrustMarkStatusEndpoint: statusParameters,
	MetadataTrustMarkListEndpoint:   markParameters,
	MetadataTrustMarkEndpoint:       markParameters,
	MetadataHistoricalKeysEndpoint:  nil,
}

var (
	kindHistoricalKeys = tokenKind{nameHistoricalKeys, TypeJWKSet, maxKeysJWTLength, ErrInvalidTrustChain}

	historicalKeyMembers = []struct {
		name     string
		required bool
		decode   func(h *HistoricalKey, raw json.RawMessage) (err error)
	}{
		{claimExpiresAt, true, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			var date *numericDate

			if date, err = decodeExpiration(raw); err == nil {
				h.ExpiresAt = date.floor()
			}

			return err
		}},
		{claimIssuedAt, false, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			var date numericDate

			if date, err = decodeNumericDate(raw); err == nil {
				h.IssuedAt = date.ceil()
			}

			return err
		}},
		{claimNotBefore, false, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			var date numericDate

			if date, err = decodeNumericDate(raw); err == nil {
				h.NotBefore = date.ceil()
			}

			return err
		}},
		{claimRevoked, false, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			h.Revoked, err = decodeKeyRevocation(raw)

			return err
		}},
	}
)

var (
	kindSignedJWKS = tokenKind{nameSignedJWKS, TypeJWKSet, maxKeysJWTLength, ErrInvalidMetadata}

	asymmetricKeyTypes = []string{keyTypeRSA, keyTypeEC, keyTypeOKP, keyTypeAKP}

	jwkPublicMembers = []string{jwkKeyType, jwkKeyID, jwkUse, jwkKeyOperations, jwkAlgorithm, "crv", "x", "y", "n", "e", "pub", "x5c", "x5u", "x5t", "x5t#S256"}

	jwkPrivateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}
)

// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. JSON of another Entity which is
// nested deeper is refused.
const maxJSONDepth = 32

var reservedHeaderParameters = []string{headerType, headerAlgorithm, headerKeyID, headerJWK, headerCritical, headerBase64}

// DefaultClockSkew is the default leeway for a time of a JWT which is in the future, such as its 'iat' Claim.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
const DefaultClockSkew = 10 * time.Second

var (
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved algorithms are used to verify digital signatures. RS256 is
	// RSASSA-PKCS1-v1_5, which ASVS Appendix C disallows, and is in the default as federations and OpenID Connect
	// depend on it. Options.Algorithms without it meets this.
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify self-contained tokens. The default has asymmetric
	// signature algorithms only, without 'none' and without HMAC.
	defaultAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify self-contained tokens. Options.Algorithms is reduced to
	// this set of asymmetric algorithms, so that it can add neither 'none' nor HMAC.
	signatureAlgorithms = []jose.SignatureAlgorithm{
		jose.RS256, jose.RS384, jose.RS512,
		jose.PS256, jose.PS384, jose.PS512,
		jose.ES256, jose.ES384, jose.ES512,
		jose.EdDSA,
		jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87,
	}
)

var standardPolicyOperators = []string{operatorValue, operatorAdd, operatorDefault, operatorOneOf, operatorSubsetOf, operatorSupersetOf, operatorEssential}

var standardOperatorTable = []*standardOperator{
	{
		name:       operatorValue,
		modifies:   true,
		configured: kindPresent | kindNull,
		parameter:  kindPresent,
		combinations: map[string]policyCondition{
			operatorAdd:        addWithinValue,
			operatorDefault:    valueNotNull,
			operatorOneOf:      valueAmongOneOf,
			operatorSubsetOf:   valueWithinSubsetOf,
			operatorSupersetOf: valueContainsSupersetOf,
			operatorEssential:  valueNotNullAndEssential,
		},
		merge: mergeEqual,
		apply: func(_, configured *policyValue) (out any, present bool, err error) {
			return configured.value, configured.kind != kindNull, nil
		},
	},
	{
		name:       operatorAdd,
		modifies:   true,
		keyed:      true,
		configured: kindArray,
		parameter:  kindArray,
		combinations: map[string]policyCondition{
			operatorValue:      addWithinValue,
			operatorDefault:    nil,
			operatorSubsetOf:   addWithinSubsetOf,
			operatorSupersetOf: nil,
			operatorEssential:  nil,
		},
		merge: mergeUnion,
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return configured.value, true, nil
			}

			return union(parameter, configured), true, nil
		},
	},
	{
		name:       operatorDefault,
		modifies:   true,
		configured: kindPresent,
		parameter:  kindPresent,
		combinations: map[string]policyCondition{
			operatorValue:      valueNotNull,
			operatorAdd:        nil,
			operatorOneOf:      nil,
			operatorSubsetOf:   nil,
			operatorSupersetOf: nil,
			operatorEssential:  nil,
		},
		merge: mergeEqual,
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return configured.value, true, nil
			}

			return parameter.value, true, nil
		},
	},
	{
		name:       operatorOneOf,
		keyed:      true,
		configured: kindArray,
		parameter:  kindString | kindNumber,
		combinations: map[string]policyCondition{
			operatorValue:     valueAmongOneOf,
			operatorDefault:   nil,
			operatorEssential: nil,
		},
		merge: func(superior, subordinate *policyValue) (merged any, err error) {
			values := intersection(superior, subordinate, false)

			if len(values) == 0 {
				return nil, errors.New("has values which have an empty intersection")
			}

			return values, nil
		},
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return nil, false, nil
			}

			if !slices.Contains(configured.keys, parameter.keys[0]) {
				return nil, false, errors.New("does not list the value of the metadata parameter")
			}

			return parameter.value, true, nil
		},
	},
	{
		name:       operatorSubsetOf,
		modifies:   true,
		keyed:      true,
		configured: kindArray,
		parameter:  kindArray,
		combinations: map[string]policyCondition{
			operatorValue:      valueWithinSubsetOf,
			operatorAdd:        addWithinSubsetOf,
			operatorDefault:    nil,
			operatorSupersetOf: subsetOfContainsSupersetOf,
			operatorEssential:  nil,
		},
		merge: func(superior, subordinate *policyValue) (merged any, err error) {
			return intersection(superior, subordinate, false), nil
		},
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return nil, false, nil
			}

			return intersection(parameter, configured, true), true, nil
		},
	},
	{
		name:       operatorSupersetOf,
		keyed:      true,
		configured: kindArray,
		parameter:  kindArray,
		combinations: map[string]policyCondition{
			operatorValue:     valueContainsSupersetOf,
			operatorAdd:       nil,
			operatorDefault:   nil,
			operatorSubsetOf:  subsetOfContainsSupersetOf,
			operatorEssential: nil,
		},
		merge: mergeUnion,
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return nil, false, nil
			}

			if !within(configured.keys, parameter.keys) {
				return nil, false, errors.New("has a value which the metadata parameter does not contain")
			}

			return parameter.value, true, nil
		},
	},
	{
		name:       operatorEssential,
		configured: kindBoolean,
		parameter:  kindPresent,
		combinations: map[string]policyCondition{
			operatorValue:      valueNotNullAndEssential,
			operatorAdd:        nil,
			operatorDefault:    nil,
			operatorOneOf:      nil,
			operatorSubsetOf:   nil,
			operatorSupersetOf: nil,
		},
		merge: func(superior, subordinate *policyValue) (merged any, err error) {
			return superior.value == true || subordinate.value == true, nil
		},
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			switch {
			case parameter != nil:
				return parameter.value, true, nil
			case configured.value == true:
				return nil, false, errors.New("requires the metadata parameter, which is absent")
			default:
				return nil, false, nil
			}
		},
	},
}

const (
	keyString  = "s"
	keyNumber  = "n"
	keyBoolean = "b"
)

const numberExponentDigits = 18

var kindResolveResponse = tokenKind{nameResolveResponse, TypeResolveResponse, maxResolveResponseLength, ErrInvalidTrustChain}

const (
	// DefaultMaxPathLength is the default number of Intermediate Entities which a ChainResolver accepts between the
	// subject and the Trust Anchor of a Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A discovery follows a path
	// through this number of Intermediate Entities at most by default.
	DefaultMaxPathLength = 5

	// DefaultMaxAuthorityHints is the default number of values of an 'authority_hints' Claim which a ChainResolver
	// inspects.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A discovery follows this
	// number of superiors of one Entity at most by default.
	DefaultMaxAuthorityHints = 5

	// DefaultMaxFetches is the default number of Entity Statements which a ChainResolver fetches in one resolution.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. One resolution makes this
	// number of outbound requests at most by default, over every path.
	DefaultMaxFetches = 20

	// DefaultMaxDuration is the default time which one resolution of a ChainResolver takes at most.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. One resolution ends after
	// this time by default.
	DefaultMaxDuration = 15 * time.Second
)

const (
	reasonNotString  = "is not a string"
	reasonNotStrings = "is not an array of strings"
	reasonEmptyArray = "is the empty array"
	reasonNotObject  = "is not a JSON object"

	reasonNotAfterEpoch = "is not a time after the epoch"
)

const (
	// ASVS v5.0.0-1.4.2: Range validation prevents integer overflows. A time of a JWT is at most this, so that adding a
	// leeway or rounding up does not overflow an int64.
	numericDateMaximum = 1 << 62
	numericDateDigits  = 19
)

var (
	statementClaims = []struct {
		name   string
		decode func(p *statementParser, raw json.RawMessage) (err error)
	}{
		{claimIssuer, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Issuer, err = decodeIdentifier(raw)

			return err
		}},
		{claimSubject, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Subject, err = decodeIdentifier(raw)

			return err
		}},
		{claimIssuedAt, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.issued, err = decodeIssuedAt(raw); err == nil {
				p.statement.IssuedAt = p.issued.ceil()
			}

			return err
		}},
		{claimExpiresAt, func(p *statementParser, raw json.RawMessage) (err error) {
			p.expires, err = decodeNumericDate(raw)

			p.statement.ExpiresAt = p.expires.floor()

			return err
		}},
		{claimJWKS, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.JWKS, p.statement.keyExpiries, err = decodeJWKS(raw, p.opts); errors.Is(err, errNoUsableKey) {
				if p.kind != KindExplicitRegistrationResponse {
					return &claimError{"has no key which is usable", err}
				}

				p.statement.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
			} else if err != nil {
				return &claimError{"is not a JWK Set of public keys which each have a unique 'kid'", err}
			}

			return nil
		}},
		{claimMetadata, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.Metadata, err = decodeMetadata(raw); err != nil {
				return &claimError{"is not a JSON object of JSON objects of metadata parameters which are not null", err}
			}

			return nil
		}},
		{claimCritical, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Crit, err = decodeCritical(raw)

			return err
		}},
		{claimAuthorityHints, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.AuthorityHints, err = decodeIdentifiers(raw, false)

			return err
		}},
		{claimTrustAnchorHints, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustAnchorHints, err = decodeIdentifiers(raw, false)

			return err
		}},
		{claimTrustMarks, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustMarks, err = decodeTrustMarks(raw)

			return err
		}},
		{claimTrustMarkIssuers, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustMarkIssuers, err = decodeTrustMarkIssuers(raw)

			return err
		}},
		{claimTrustMarkOwners, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustMarkOwners, err = decodeTrustMarkOwners(raw, p.opts)

			return err
		}},
		{claimConstraints, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.Constraints, err = decodeConstraints(raw); err != nil {
				return &claimError{"is not a JSON object of constraints which are valid", err}
			}

			return nil
		}},
		{claimMetadataPolicy, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.MetadataPolicy, err = decodeMetadataPolicy(raw); err != nil {
				return &claimError{"is not a JSON object of three levels of JSON objects", err}
			}

			return nil
		}},
		{claimMetadataPolicyCritical, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.MetadataPolicyCrit, err = decodePolicyCritical(raw)

			return err
		}},
		{claimSourceEndpoint, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.SourceEndpoint, err = decodeSourceEndpoint(raw)

			return err
		}},
		{claimAudience, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Audience, err = decodeAudience(raw)

			return err
		}},
		{claimTrustAnchor, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustAnchor, err = decodeIdentifier(raw)

			return err
		}},
	}

	statementClaimNames = []string{
		claimIssuer, claimSubject, claimIssuedAt, claimExpiresAt, claimJWKS, claimMetadata, claimCritical,
		claimAuthorityHints, claimTrustAnchorHints, claimTrustMarks, claimTrustMarkIssuers, claimTrustMarkOwners,
		claimConstraints, claimMetadataPolicy, claimMetadataPolicyCritical, claimSourceEndpoint,
		claimAudience, claimTrustAnchor,
	}

	entityConfigurationClaims = []string{claimAuthorityHints, claimTrustAnchorHints, claimTrustMarks, claimTrustMarkIssuers, claimTrustMarkOwners}

	subordinateStatementClaims = []string{claimConstraints, claimMetadataPolicy, claimMetadataPolicyCritical, claimSourceEndpoint}
)

const algorithmPrefixSymmetric = "HS"

var kindStatusResponse = tokenKind{nameStatusResponse, TypeTrustMarkStatusResponse, maxKeysJWTLength, ErrInvalidTrustChain}

const maxTrustMarkLength = int(DefaultMaxBodyBytes)

var (
	trustMarkClaims = []struct {
		name     string
		required bool
		decode   func(p *parsedTrustMark, raw json.RawMessage) (err error)
	}{
		{claimIssuer, true, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			p.mark.Issuer, err = decodeIdentifier(raw)

			return err
		}},
		{claimSubject, true, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			p.mark.Subject, err = decodeIdentifier(raw)

			return err
		}},
		{claimTrustMarkType, true, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			p.mark.Type, err = decodeValue(raw)

			return err
		}},
		{claimIssuedAt, true, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			if p.issued, err = decodeIssuedAt(raw); err == nil {
				p.mark.IssuedAt = p.issued.ceil()
			}

			return err
		}},
		{claimExpiresAt, false, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			if p.expires, err = decodeExpiration(raw); err == nil {
				p.mark.ExpiresAt = p.expires.floor()
			}

			return err
		}},
		{claimLogoURI, false, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			p.mark.LogoURI, err = decodeWebURL(raw)

			return err
		}},
		{claimReference, false, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			p.mark.Ref, err = decodeWebURL(raw)

			return err
		}},
		{claimDelegation, false, func(p *parsedTrustMark, raw json.RawMessage) (err error) {
			p.mark.Delegation, err = decodeValue(raw)

			return err
		}},
	}

	trustMarkDelegationClaims = []struct {
		name     string
		required bool
		decode   func(d *trustMarkDelegation, raw json.RawMessage) (err error)
	}{
		{claimIssuer, true, func(d *trustMarkDelegation, raw json.RawMessage) (err error) {
			d.issuer, err = decodeIdentifier(raw)

			return err
		}},
		{claimSubject, true, func(d *trustMarkDelegation, raw json.RawMessage) (err error) {
			d.subject, err = decodeIdentifier(raw)

			return err
		}},
		{claimTrustMarkType, true, func(d *trustMarkDelegation, raw json.RawMessage) (err error) {
			d.markType, err = decodeValue(raw)

			return err
		}},
		{claimIssuedAt, true, func(d *trustMarkDelegation, raw json.RawMessage) (err error) {
			d.issued, err = decodeIssuedAt(raw)

			return err
		}},
		{claimExpiresAt, false, func(d *trustMarkDelegation, raw json.RawMessage) (err error) {
			d.expires, err = decodeExpiration(raw)

			return err
		}},
	}

	trustMarkClaimNames = []string{
		claimIssuer, claimSubject, claimTrustMarkType, claimIssuedAt, claimExpiresAt, claimLogoURI, claimReference, claimDelegation,
	}

	otherTypes = []string{
		TypeEntityStatement, TypeTrustMarkDelegation, TypeResolveResponse, TypeJWKSet, TypeTrustMarkStatusResponse, TypeExplicitRegistrationResponse,
		typeClientAssertion,
	}

	moduleTypes = []string{
		"at+jwt", "software-statement+jwt", "logout+jwt", "oauth-authz-req+jwt", "client-authentication+jwt", "token-introspection+jwt", "dpop+jwt",
		"oauth-id-jag+jwt", "txntoken+jwt", "secevent+jwt", "openid4vci-proof+jwt", "key-attestation+jwt", "oauth-client-attestation+jwt",
		"oauth-client-attestation-pop+jwt", "openidvci-issuer-metadata+jwt", "statuslist+jwt", "kb+jwt",
	}
)
