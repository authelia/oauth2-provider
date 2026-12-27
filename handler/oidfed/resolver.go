// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// RegistrationTypesProvider provides the client registration types of the authorization server, as
// oauth2.OpenIDFederationConfigProvider does.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
type RegistrationTypesProvider interface {
	// GetOpenIDFederationClientRegistrationTypes returns the supported client registration types.
	GetOpenIDFederationClientRegistrationTypes(ctx context.Context) (types []string)
}

// Config configures a Resolver.
//
// A Trust Chain proves that the superiors up to the Trust Anchor vouch for an Entity Identifier with certain keys and
// metadata. It does not prove that these are of the party which controls the URL of the identifier: every entity of
// the federation whose superiors do not constrain it can act as a superior and make a statement about any identifier.
// What the specification provides against it is the constraints which the superiors set, 'max_path_length' and
// 'naming_constraints'.
//
// The Resolver therefore registers an entity automatically only with an Entity Configuration which the entity confirms
// at its own location, see ResolveOpenIDFederationClient, and a 'trust_chain' alone never registers one. An entity
// which publishes no Entity Configuration can not register automatically, and one whose location does not answer can
// neither register nor renew its registration, except with a 'trust_chain' which a key of its stored registration
// signed. Section 9 lets a client whose registration method gives the server its Entity Configuration publish none,
// which arguably includes one that sends a 'trust_chain': it is refused as well, as the Trust Chain is a hint which the
// server MAY use.
//
// An Explicit Registration request needs the same confirmation, unless a Trust Anchor of Chains or one of
// TrustedIntermediates issued every Subordinate Statement of its Trust Chain: an entity which publishes no Entity
// Configuration, or whose location does not answer, is then registered from its request.
//
// RequiredTrustMarks, Policy, Filter and Validators decide about a registration when it is made. A change of one of
// them applies to a stored registration when it is made again, at the latest when MaxLifespan after it was made ends.
// Scopes, GrantTypes, ResponseTypes, TokenEndpointAuthMethods and MaxLifespan also apply to a stored registration.
//
// Storage, Policy, Filter, Validators, Strategy and the Status of TrustMarks must return when the context they are
// given ends, as nothing else ends them. A resolution in which one does not return keeps its place in the limits on
// concurrent resolutions until it does, and every request which shares it fails after ResolutionTimeout. An operation
// of the Storage which writes or deletes a registration and does not return also keeps every other registration from
// being stored. The Strategy and a read of the Storage are called with the context of the request, which waits for
// them without another bound.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
type Config struct {
	// Storage persists the registrations. Required. See Config for the context it is called with.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	Storage oauth2.OpenIDFederationStorage

	// Chains resolves and validates Trust Chains. Required. The Clock of its Options is the current time of the Resolver
	// and of its own validation without a Clock of the Config. Its StatementCache is not read for an entity with a
	// stored registration, nor for an Explicit Registration request, and expires a statement by the system time. The
	// one of TrustMarks.Chains is always read.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10
	Chains *federation.ChainResolver

	// Clock provides the Clock of every time decision, through clock.GetClock; for an OpenID Provider, the
	// configuration of the provider. When nil, the Clock of Chains.Options() is used, and clock.Real when that is nil.
	// When set, its Clock is also the current time of every call of Chains, with federation.WithClock, and of
	// TrustMarks, with federation.WithTrustMarkClock: the Clock of their Options is not used. A Clock which it returns
	// as nil is clock.Real, and not the Clock of Chains.Options().
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	Clock clock.Provider

	// Issuer is the Entity Identifier of this authorization server, which a 'peer_trust_chain' must begin at.
	// Required.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
	Issuer string

	// RegistrationTypes provides the client registration types, which are read for every resolution. Defaults to
	// ValidatorConfig when it implements RegistrationTypesProvider, as *oauth2.Config does, and is otherwise required.
	// It must be the configuration which is given to oauth2.GetClient: it also says whether a Client Identifier URL may be
	// resolved as a Client ID Metadata Document. Every Client Identifier URL is treated as one which may when it is
	// neither an oauth2.OpenIDFederationConfigProvider nor an oauth2.ClientIDMetadataDocumentConfigProvider.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	RegistrationTypes RegistrationTypesProvider

	// HTTPClient fetches the 'signed_jwks_uri' of an entity, and its 'sector_identifier_uri' when Validators has an
	// *rfc7591.SectorIdentifierValidator. It must refuse special-use addresses, see
	// oauth2.NewSpecialUseAddressGuardedHTTPClient, and NewResolver refuses one which evidently does not. An entity
	// which has a 'signed_jwks_uri' is refused when it is nil, whether or not the entity has other keys. The keys it
	// obtained are those of the client for as long as the registration is stored: it is not fetched again before the
	// registration is made again, so a key which the entity adds is not accepted and one which it removes is accepted
	// until then. A 'jwks_uri' is not fixed in this way.
	//
	// A cache which it has from resilient.WithETagCache is used. With resilient.WithFreshness the cache answers from a
	// response it stored, without a request, for as long as the headers of that response permit, so a signed JWK Set
	// which was replaced is then not seen when the registration is made again before that.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	HTTPClient *resilient.Client

	// TrustMarks validates Trust Marks. Required when RequiredTrustMarks is not empty. No Trust Mark is validated when
	// it is nil, and Policy is then called without any. Its Status must return when the context ends, see Config.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	TrustMarks *federation.TrustMarkValidator

	// RequiredTrustMarks is the Trust Mark types of which an entity must have a valid Trust Mark of at least one. The
	// type must be one the Trust Anchor lists in 'trust_mark_issuers' or 'trust_mark_owners', whatever
	// TrustMarks.AcceptUnlistedTypes is. A Trust Mark without an 'exp' Claim only counts when TrustMarks.Status is
	// set, as nothing else would tell that it was revoked. When no Trust Mark counts and one of a required type could
	// not be validated for a temporary reason, the entity is refused with ErrTemporarilyUnavailable. The registration
	// ends no later than the decision about the Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.4
	RequiredTrustMarks []string

	// MaxTrustMarks bounds the Trust Marks of one entity which are validated, those of the RequiredTrustMarks types
	// first, where a Trust Mark which is repeated is counted once. Defaults to DefaultMaxTrustMarks.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxTrustMarks int

	// Policy decides whether an entity may be registered, after its Trust Chain and the RequiredTrustMarks were
	// validated. It is called once for a registration and not for one which is stored. The marks are those which were
	// validated: one which is not valid, could not be validated or is beyond MaxTrustMarks is left out. An error is
	// ErrInvalidTrustChain, except for one which is a temporarily_unavailable, invalid_metadata, invalid_trust_anchor
	// or server_error error of package federation or oauth2, or an error of a context, which keeps its meaning.
	// It must return when the context ends, see Config. Optional.
	//
	// The chain may have Intermediate Entities which the operator does not know, as any entity can be one when its
	// superiors do not constrain it. A Policy which accepts a chain only when the operator knows the Issuer of every one
	// of chain.Statements after the first decides which of them may vouch for a client. One which looks at the Issuer of
	// the second alone does not, as anyone who can be an Intermediate Entity can also make that one.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	Policy func(ctx context.Context, chain *federation.TrustChain, marks []*federation.TrustMark) (err error)

	// RequireTrustChain refuses an entity without a usable registration when the request has no 'trust_chain' which is
	// valid, and no Trust Chain is discovered. The Entity Configuration of the entity and of every Intermediate Entity of
	// the 'trust_chain' is still requested, to confirm it as ResolveOpenIDFederationClient describes, and one which the
	// entity or an Intermediate Entity does not confirm is refused. It therefore costs one request to the entity and one
	// to each Intermediate Entity, and not none, as the static Trust Chain of Section 18.1 does. No statement is requested
	// from a superior: a 'trust_chain' which is older than the stored automatic registration is not used, and with one
	// which is not older an old Subordinate Statement can be sent again until it expires. A usable stored registration is
	// served for a request without a 'trust_chain'. An identifier without evidence that it is a Federation Entity is
	// reported as not found, for which oauth2.GetClient goes on to a Client ID Metadata Document.
	//
	// While Client ID Metadata Documents are resolved as well, anyone can send the Trust Chain of an entity which
	// publishes such a document: its statements are public. The identifier is then the client of the registration until
	// that ends, and not that of the document.
	//
	// The 'trust_chain' is only read from a Request Object, and not from a client assertion. An entity which is not
	// registered therefore can not register by a pushed authorization request which has a client assertion but no Request
	// Object.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	RequireTrustChain bool

	// Filter adjusts the metadata of an entity after it was reduced to what is permitted and before Validators run.
	// Optional. It must return when the context ends, see Config. It is where the operator grants an 'audience',
	// 'resource', 'authorization_details_types' or 'token_exchange_permitted_client_ids' value, which are otherwise
	// discarded. The scopes, grant types, response types and authentication methods it sets are held to the same bounds as
	// those of the entity.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	Filter oauth2.ClientRegistrationMetadataStrategy

	// Validators run in order against the metadata of an entity. When nil, the validator of
	// rfc7591.NewLocalMetadataDocumentValidator built from ValidatorConfig is used, and a 'sector_identifier_uri' is
	// refused as it is not validated. An empty non-nil slice runs none. An *rfc7591.SectorIdentifierValidator fetches with
	// HTTPClient in place of the HTTP client it was built with, and requires it. Any other validator which fetches a URL
	// of the entity, including one which wraps that one, must refuse special-use addresses itself, and must keep what it
	// fetched out of the hint of its error, which a RegistrationHandler answers with. Each must return when the context
	// ends, see Config.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	Validators []oauth2.ClientRegistrationValidator

	// ValidatorConfig configures the default validator. Required when Validators is nil. When set, the grant types,
	// response types, response modes and authentication methods are also reduced to those it reports as supported.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	ValidatorConfig rfc7591.LocalValidatorConfig

	// Strategy builds the client. It must return when the context ends, see Config. Defaults to DefaultClientStrategy.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12
	Strategy ClientStrategy

	// Scopes is the complete set of scopes a client may have. The 'scope' of an entity is reduced to them when it is
	// registered and again whenever the registration is served. An entity without a 'scope' has the 'openid' scope
	// when it is one of them, and one with an empty 'scope' has none. A client registration scope is never permitted.
	// Defaults to openid.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	Scopes []string

	// GrantTypes is the complete set of grant types a client may use, applied as Scopes is. The implicit grant type is
	// not permitted. Defaults to authorization_code and refresh_token.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	GrantTypes []string

	// ResponseTypes is the complete set of response types a client may use, applied as Scopes is. Only code and none
	// are permitted. Defaults to code.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	ResponseTypes []string

	// TokenEndpointAuthMethods is the set of authentication methods a client may use, each private_key_jwt or
	// self_signed_tls_client_auth. A client of explicit registration may also use those which
	// RegistrationConfig.AllowClientSecret permits, and one which is stored keeps its client secret until it expires.
	//
	// The 'token_endpoint_auth_method' of an entity must be one of them, and is client_secret_basic when it is omitted.
	// With 'token_endpoint_auth_methods_supported' it is replaced by one of that list when it is not permitted or the
	// keys of the entity can not be used with it, private_key_jwt first. At least one value must be supported by the
	// configuration which is given to oauth2.GetClient, as no entity can be registered otherwise, which
	// ProviderMetadata can not check. The self_signed_tls_client_auth method requires a key with an 'x5c' member in a
	// 'jwks', and the keys of a 'jwks_uri' are not inspected. Defaults to DefaultTokenEndpointAuthMethods.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.2.2
	TokenEndpointAuthMethods []string

	// AllowedDomainSuffixes restricts the hosts of the Entity Identifiers which are resolved, before a request is
	// sent, and applies to a stored registration as well. A value permits the domain and its subdomains, and only the
	// subdomains when it begins with a dot. No IP address is permitted when a value is set. Empty permits every host.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	AllowedDomainSuffixes []string

	// TrustedIntermediates is the Entity Identifiers of Intermediate Entities whose Subordinate Statements are trusted as
	// those of a Trust Anchor of Chains are, compared as exact strings. An entity which publishes no Entity
	// Configuration, which Section 9 permits a client whose registration gives the server its Entity Configuration, or
	// whose location does not answer, is registered by an Explicit Registration request only when a Trust Anchor of
	// Chains or one of these issued every Subordinate Statement of its Trust Chain. Such a request is registered also
	// when it replaces a stored registration which has other keys, and a Trust Anchor of Chains has this power without
	// an entry here. It has no effect on Automatic Registration, nor on an entity which publishes an Entity
	// Configuration. Each must be an Entity Identifier.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-9
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	TrustedIntermediates []string

	// MaxLifespan bounds the lifetime of a registration, which never exceeds that of its Trust Chain, of the keys of the
	// client which have an expiration time, and of the required Trust Mark. A stored registration is served only until
	// this long after it was made, also when it was made with a longer one, and the entity is then registered again.
	// No 'trust_chain' which is sent again makes a registration last longer with keys or metadata which the entity
	// replaced, as long as the entity answers with an Entity Configuration which its superiors vouch for. With
	// RequireTrustChain one can do so with a statement of a superior which the superior replaced, until that statement
	// expires. Defaults to DefaultMaxLifespan.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	MaxLifespan time.Duration

	// MaxConcurrentResolutions bounds the resolutions in progress at once, and MaxConcurrentResolutionsPerDomain those
	// of one registrable domain. An IPv4 address is its own domain, and an IPv6 address belongs to the domain of its
	// /48 prefix. Half of each, rounded down, is reserved for an entity with a stored registration or a request with a
	// valid 'trust_chain', and half of that half for a stored registration alone. They default to
	// DefaultMaxConcurrentResolutions and DefaultMaxConcurrentResolutionsPerDomain.
	//
	// The Explicit Registration requests which neither a key of a stored registration signed nor have a valid Trust Chain
	// are counted apart, up to the same numbers and without a reserved part, so that neither they nor the lookups of
	// entities which are not known can take the places of the other. Up to twice each number of resolutions can therefore
	// be in progress at once when a RegistrationHandler is used.
	//
	// An identifier without evidence that it is a Federation Entity is undetermined when a limit is reached, for which
	// oauth2.GetClient goes on to a Client ID Metadata Document. An entity which is known, and a request with a
	// 'trust_chain', is refused with ErrTemporarilyUnavailable.
	//
	// A party which controls enough domains can occupy every resolution of identifiers which are not known, each for
	// ResolutionTimeout, and for longer when a function of the Config does not return when its context ends. An entity
	// which was not seen before is then not resolved, and one which also publishes a Client ID Metadata Document is the
	// client of that document for the lookup. Nothing of this is remembered, so the next lookup for which no limit is
	// reached resolves the entity.
	//
	// AllowedDomainSuffixes keeps the identifiers of other domains from the resolutions, and not those below a domain
	// which it permits: anyone can name hosts below one, which need not exist, and use up what ResolutionRatePerDomain and
	// ResolutionBurstPerDomain leave for its unknown entities. Explicit Registration requests can occupy the resolutions
	// which are counted for them in the same way, and the sender also names the superiors, whose hosts are asked whatever
	// they are. RequireTrustChain prevents that resolutions are started for an identifier without a valid Trust Chain.
	// Otherwise only a limit on the requests of one sender in front of the endpoints prevents it. An entity with a usable
	// registration is served meanwhile.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxConcurrentResolutions          int
	MaxConcurrentResolutionsPerDomain int

	// ResolutionRatePerDomain and ResolutionBurstPerDomain bound how often a resolution is started for one registrable
	// domain: up to ResolutionBurstPerDomain at once, then ResolutionRatePerDomain per second. The burst is reserved, and
	// Explicit Registration requests are counted apart, as MaxConcurrentResolutions describes. They default to
	// DefaultResolutionRatePerDomain and DefaultResolutionBurstPerDomain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	ResolutionRatePerDomain  float64
	ResolutionBurstPerDomain int

	// MaxRegistrationsPerDomain bounds the registrations stored for one registrable domain, expired or not. One which is
	// expired is kept for 24 hours. An identifier without a stored registration is not resolved while its domain has this
	// many, before a request is sent, with the outcome which MaxConcurrentResolutions describes: an entity which was not
	// seen before and also publishes a Client ID Metadata Document is the client of that document for the lookup. An
	// entity which was resolved is refused when its domain reached this many in the meantime. Defaults to
	// DefaultMaxRegistrationsPerDomain, and a negative value disables it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxRegistrationsPerDomain int

	// ResolutionTimeout bounds one resolution: the context of every request, hook and storage operation of it ends
	// then, and a request which waits for it fails a second later at the latest. Defaults to DefaultResolutionTimeout.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	ResolutionTimeout time.Duration

	// OnError receives the cause of every error which no request is answered with: a registration from a 'trust_chain'
	// which failed while the stored registration is served, a 'trust_chain' which was not used as it is not valid, is that
	// of another entity or is older than the stored registration, a Trust Mark which did not validate, an Entity
	// Configuration which could not be fetched for an update, and expired registrations which could not be deleted. It is
	// not called for an error which ResolveOpenIDFederationClient returns. It also receives each failure of this
	// authorization server which a RegistrationHandler answered with 'server_error', which does not have the cause. A nil
	// OnError drops the cause.
	//
	// Anyone can cause most of these without authentication, with a request which names an entity and has any
	// 'trust_chain', as often as requests are accepted. The error may have text which the sender of the request chose.
	//
	// It also receives the failure of a resolution which ResolveOpenIDFederationClientKeys started for a Request Object,
	// a client assertion or a signed authentication request and which had its place in the limits, as the request is
	// answered as one with an unknown key. Anyone can cause it for a known client, once in 60 seconds. A failure of
	// this authorization server is given to it also when the resolution had no place in the limits.
	//
	// It is safe for concurrent use and returns promptly. An error of a resolution is given to it after the requests
	// which waited for the resolution are answered and its place in the limits is free, and any other by the request:
	// one which does not return delays no resolution and no other request, and keeps its goroutine. A panic of it is
	// recovered.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	OnError func(ctx context.Context, err error)
}

// Resolver is the default oauth2.OpenIDFederationClientResolver. It is safe for concurrent use.
//
// It remembers for 24 hours that an identifier is a Federation Entity, which is when its Entity Configuration was
// obtained from its own endpoint or a registration of it is stored, and never from a 'trust_chain'. It
// remembers for 1 minute that an identifier without that evidence publishes no Entity Configuration, and for 30 seconds
// that no usable answer was obtained, and sends no request for it in that time unless the request has a valid
// 'trust_chain'. Such an answer is also used in place of a limit which is reached until it is 1 hour old, and a limit
// which is reached is not remembered. At most 16384 identifiers are remembered for each, and 1024 of one registrable
// domain.
//
// It remembers for 30 seconds that a Federation Entity was refused, for each Trust Anchor which a 'peer_trust_chain'
// requested, and answers a request without a valid 'trust_chain' with the same error. A temporary failure is not
// remembered for such a request. A resolution for a valid 'trust_chain' which failed for any reason is remembered for
// 30 seconds for requests with the same one only: the stored registration is served when it is usable, and the same
// error is returned when it is not. At most 1024 failures are remembered, and 64 of one registrable domain. The memory
// is that of the Resolver and is not shared between instances.
//
// It remembers for 60 seconds that the keys of an entity were resolved again for a JWT with an unknown 'kid', see
// ResolveOpenIDFederationClientKeys. At most 16384 entities are remembered for this, and 1024 of one registrable
// domain: the earliest is forgotten for another one, and can then be resolved again before the 60 seconds have passed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
type Resolver struct {
	config Config
	clock  clock.Clock

	limits   *limiter
	explicit *limiter
	evidence *memory[bool]
	answers  *memory[bool]
	refusals *memory[error]
	lookups  *memory[*keyLookup]

	mu       sync.Mutex
	inflight map[string]*resolution
	stores   chan struct{}
	pruneAt  atomic.Int64
}

type resolution struct {
	done         chan struct{}
	stored       bool
	registration *oauth2.OpenIDFederationRegistration
	err          error
}

type hints struct {
	chain         *federation.TrustChain
	configuration *federation.EntityStatement
	stored        *jose.JSONWebKeySet
	issued        time.Time
	anchor        string
	valid         bool
	fresh         bool
	replaces      bool
	keys          bool
	admitted      *atomic.Bool
}

// supplied returns the Entity Configuration which the 'trust_chain' of the request gives, or nil.
func (h *hints) supplied() (configuration *federation.EntityStatement) {
	if h.chain != nil {
		return h.chain.Statements[0]
	}

	return h.configuration
}

// GetOpenIDFederationReservedIdentifiers returns the Entity Identifiers of the Trust Anchors of Config.Chains, which
// oauth2.GetClient therefore never resolves as a client. Those of other superiors of this authorization server have to
// be configured, see oauth2.OpenIDFederationReservedIdentifiersProvider.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func (r *Resolver) GetOpenIDFederationReservedIdentifiers(_ context.Context) (identifiers []string) {
	return r.config.Chains.TrustAnchors()
}

// NewResolver returns a new *Resolver, or an error when the config is incomplete or permits a client which automatic
// registration does not.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
func NewResolver(config Config) (resolver *Resolver, err error) {
	if reflection.IsNil(config.Storage) {
		return nil, errors.New("oidfed: the storage is required")
	}

	// ASVS v5.0.0-9.1.3: key material must come from a pre-configured trusted source, so there is no resolver without
	// Trust Anchors.
	if len(config.Chains.TrustAnchors()) == 0 {
		return nil, errors.New("oidfed: the chain resolver is required and must be made by federation.NewChainResolver")
	}

	if !oauth2.IsOpenIDFederationEntityIdentifier(config.Issuer) {
		return nil, fmt.Errorf("oidfed: the issuer %q is not an Entity Identifier", config.Issuer)
	}

	for _, id := range config.TrustedIntermediates {
		if !oauth2.IsOpenIDFederationEntityIdentifier(id) {
			return nil, fmt.Errorf("oidfed: the trusted intermediate %q is not an Entity Identifier", id)
		}
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	if config.HTTPClient != nil {
		// ASVS v5.0.0-1.3.6: outbound requests need protection against SSRF, so an HTTP client which evidently connects
		// to every address is refused.
		if err = httpguard.Validate(config.HTTPClient); err != nil {
			return nil, fmt.Errorf("oidfed: the HTTP client is refused: %w", err)
		}
	}

	if err = applyValidatorDefaults(&config); err != nil {
		return nil, err
	}

	if len(config.RequiredTrustMarks) != 0 && (config.TrustMarks == nil || len(config.TrustMarks.Chains.TrustAnchors()) == 0) {
		return nil, errors.New("oidfed: the Trust Mark validator is required when a Trust Mark is required")
	}

	if reflection.IsNil(config.Strategy) {
		config.Strategy = DefaultClientStrategy{}
	}

	if err = applyClientDefaults(&config); err != nil {
		return nil, err
	}

	applyLimitDefaults(&config)

	fallback := config.Chains.Options().Clock

	if fallback == nil {
		fallback = clock.Real{}
	}

	return &Resolver{
		config:   config,
		clock:    fallback,
		limits:   newLimiter(&config),
		explicit: newLimiter(&config),
		evidence: newMemory[bool](evidenceLifespan, memorySize, memoryDomainSize),
		answers:  newMemory[bool](staleLifespan, memorySize, memoryDomainSize),
		refusals: newMemory[error](refusalLifespan, refusalsSize, refusalsDomainSize),
		lookups:  newMemory[*keyLookup](unknownKeyInterval, memorySize, memoryDomainSize),
		inflight: map[string]*resolution{},
		stores:   make(chan struct{}, 1),
	}, nil
}

func applyValidatorDefaults(config *Config) (err error) {
	if reflection.IsNil(config.ValidatorConfig) {
		config.ValidatorConfig = nil
	}

	if config.Validators == nil {
		if config.ValidatorConfig == nil {
			return errors.New("oidfed: the validator config is required when no validators are configured")
		}

		config.Validators = []oauth2.ClientRegistrationValidator{rfc7591.NewLocalMetadataDocumentValidator(config.ValidatorConfig), sectorIdentifierValidator{}}
	}

	config.Validators = slices.Clone(config.Validators)

	for i, validator := range config.Validators {
		if _, ok := validator.(*rfc7591.SectorIdentifierValidator); !ok {
			continue
		}

		if config.HTTPClient == nil || config.HTTPClient.HTTPClient == nil {
			return errors.New("oidfed: the HTTP client is required when the validators include an rfc7591.SectorIdentifierValidator")
		}

		config.Validators[i] = rfc7591.NewSectorIdentifierValidator(&sectorIdentifierConfig{client: config.HTTPClient})
	}

	if reflection.IsNil(config.RegistrationTypes) {
		provider, ok := config.ValidatorConfig.(RegistrationTypesProvider)
		if !ok {
			return errors.New("oidfed: the registration types are required when the validator config does not provide them")
		}

		config.RegistrationTypes = provider
	}

	return nil
}

func applyClientDefaults(config *Config) (err error) {
	if len(config.Scopes) == 0 {
		// ASVS v5.0.0-10.4.11: a client must only be assigned the scopes it needs, so the default is openid only.
		config.Scopes = []string{consts.ScopeOpenID}
	}

	if len(config.GrantTypes) == 0 {
		// ASVS v5.0.0-10.4.4: a client must only have the grants it needs, so the default is the code and refresh token
		// grants.
		config.GrantTypes = []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken}
	}

	if len(config.ResponseTypes) == 0 {
		config.ResponseTypes = []string{consts.ResponseTypeAuthorizationCodeFlow}
	}

	if len(config.TokenEndpointAuthMethods) == 0 {
		// ASVS v5.0.0-10.4.16: a client must use strong authentication based on public keys, which are the only methods
		// of the default.
		config.TokenEndpointAuthMethods = slices.Clone(DefaultTokenEndpointAuthMethods)
	}

	// ASVS v5.0.0-10.4.4: the implicit grant must no longer be used, so it can not be configured.
	if slices.Contains(config.GrantTypes, consts.GrantTypeImplicit) {
		return fmt.Errorf("oidfed: the grant type '%s' is not permitted", consts.GrantTypeImplicit)
	}

	for _, responseType := range config.ResponseTypes {
		// ASVS v5.0.0-10.6.1: an OpenID Provider must only permit the code, ciba, id_token and id_token code response
		// modes, so any other response type is refused.
		if !isPermittedResponseType(responseType) {
			return fmt.Errorf("oidfed: the response type %q is not permitted", responseType)
		}
	}

	for _, method := range config.TokenEndpointAuthMethods {
		// ASVS v5.0.0-10.4.16: a client must use strong authentication based on public keys, so no other method can be
		// configured.
		if method != consts.ClientAuthMethodPrivateKeyJWT && method != consts.ClientAuthMethodSelfSignedTLSClientAuth {
			return fmt.Errorf("oidfed: the token endpoint authentication method %q is not permitted for automatic registration", method)
		}
	}

	return nil
}

func applyLimitDefaults(config *Config) {
	if config.MaxTrustMarks <= 0 {
		config.MaxTrustMarks = DefaultMaxTrustMarks
	}

	if config.MaxLifespan <= 0 {
		config.MaxLifespan = DefaultMaxLifespan
	}

	if config.MaxConcurrentResolutions <= 0 {
		config.MaxConcurrentResolutions = DefaultMaxConcurrentResolutions
	}

	if config.MaxConcurrentResolutionsPerDomain <= 0 {
		config.MaxConcurrentResolutionsPerDomain = DefaultMaxConcurrentResolutionsPerDomain
	}

	if !(config.ResolutionRatePerDomain > 0) {
		config.ResolutionRatePerDomain = DefaultResolutionRatePerDomain
	}

	if config.ResolutionBurstPerDomain <= 0 {
		config.ResolutionBurstPerDomain = DefaultResolutionBurstPerDomain
	}

	switch {
	case config.MaxRegistrationsPerDomain == 0:
		config.MaxRegistrationsPerDomain = DefaultMaxRegistrationsPerDomain
	case config.MaxRegistrationsPerDomain < 0:
		config.MaxRegistrationsPerDomain = 0
	}

	if config.ResolutionTimeout <= 0 {
		config.ResolutionTimeout = DefaultResolutionTimeout
	}
}

// ResolveOpenIDFederationClient returns the client of the Entity Identifier id, with the outcomes which
// oauth2.OpenIDFederationClientResolver describes.
//
// A stored registration which is not expired, whose type is configured and whose Trust Anchor is trusted is served
// without a request. It is expired at its ExpiresAt, and Config.MaxLifespan after it was made when that is earlier. An
// automatic registration which the Config no longer permits or which has no metadata is not served, and is made again.
// An explicit registration is never replaced by an automatic one before it expires: one which the Config no longer
// permits is ErrInvalidMetadata until it expires or the entity registers again. Any other registration is never
// served, and is replaced.
//
// Nothing is resolved without automatic registration: an identifier which is known to be that of a Federation Entity and
// has no registration which is served is ErrInvalidClient, with a hint that the entity has to register again unless its
// host is not permitted. The error is the same with automatic registration for an entity whose explicit registration is
// expired, or is not served for another reason, when its metadata is obtained and the 'client_registration_types' which
// its superiors leave does not have the value 'automatic'.
//
// An entity without a stored registration is registered from the 'trust_chain' of the request when it is valid and
// confirmed, and otherwise from a Trust Chain which is discovered. A 'trust_chain' is confirmed at the configuration
// endpoints of the entity and of its Intermediate Entities, with one request each. The entity confirms its Entity
// Configuration with a key it publishes, and the later one of the two is used. An Intermediate Entity confirms the
// statement it issued in the same way, and the issuer of the statement about it with its 'authority_hints'. When the
// key of the Entity Configuration of the 'trust_chain' is not published, only the published one is used.
//
// When the entity answers that it publishes no Entity Configuration, the 'trust_chain' is not used and the request is
// ErrInvalidTrustChain. When it gives no usable answer, the request is ErrTemporarilyUnavailable. Neither tells a later
// request whether the identifier is that of a Federation Entity. The request is also refused when the published Entity
// Configuration is not valid.
//
// For an entity with a stored registration the 'trust_chain' of a request is never used as it is, as anyone can send an
// old one again. One whose Entity Configuration was issued later than that of the stored automatic registration gives
// its Entity Configuration and names the Trust Anchor. One which was issued at the same time, or for which the stored
// registration is an explicit one, names the Trust Anchor only, and one which was issued earlier is not used. Every
// statement is then obtained from the entity and its superiors, without the StatementCache of Config.Chains. The Entity
// Configuration of the 'trust_chain' is used only when a key the entity publishes signed it, and it is later than the
// published one or that has no Trust Chain, so that such an update can cost two resolutions. When the entity publishes
// none which is valid, it is used only when a key of the Entity Configuration of the stored registration signed it
// which has not expired, until 24 hours after the registration expired, and never when the entity answers that it
// publishes none. For an identifier which may be that of a Client ID Metadata Document it is then not used at all,
// unless the entity publishes one which is not valid and the key is that of the stored registration. A stored
// registration which is usable is replaced in this way for a later Entity Configuration and for another Trust Anchor,
// and is served when that fails. With Config.RequireTrustChain nothing is obtained from the superiors, and a
// 'trust_chain' which was not issued earlier is used once it is confirmed.
// A registration which is usable is kept after the one request to the entity when no key which the entity publishes
// signed the Entity Configuration of the 'trust_chain', the Trust Anchor is the same and the published one is not later
// than that of the registration, as anyone can make such a 'trust_chain'.
//
// An entity whose stored registration is expired therefore depends on its superiors being available, also when its
// request has a complete 'trust_chain', where one without a stored registration does not. A 'trust_chain' without the
// Entity Configuration of its Trust Anchor causes a request for that when a Trust Mark is validated, whatever is stored
// and whatever Config.RequireTrustChain is.
//
// A Trust Chain which is discovered replaces a registration which is not served whatever its time is, as it is what
// the entity and its superiors publish: an entity whose clock went back could otherwise not be registered again.
//
// A 'trust_chain' which is not valid is not used, and does not fail the request unless Config.RequireTrustChain is
// set. A 'peer_trust_chain' which is not valid, does not begin at Config.Issuer or does not end at the Trust Anchor of
// a valid 'trust_chain' is ErrInvalidTrustChain, one which ends at a Trust Anchor that Config.Chains does not have is
// ErrInvalidTrustAnchor, one whose metadata policy fails is ErrInvalidMetadata, and one which this server can not
// validate for a reason of its own is ErrServerError, also for an entity with a stored registration. A registration
// which is made uses the Trust Anchor it ends at. A 'peer_trust_chain' alone does not replace a registration.
//
// An expired registration is kept until 24 hours after it expired, whatever the entity publishes, as an old Trust Chain
// is recognized by it. A statement which is valid for longer than that can be sent again afterwards and registers the
// entity until it expires.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func (r *Resolver) ResolveOpenIDFederationClient(ctx context.Context, id string) (client oauth2.Client, err error) {
	if !oauth2.IsOpenIDFederationEntityIdentifier(id) {
		return nil, errUnknown(id, true, false, "it is not an Entity Identifier")
	}

	r.prune(ctx)

	var (
		registration *oauth2.OpenIDFederationRegistration
		h            hints
	)

	if registration, err = r.load(ctx, id); err != nil {
		return nil, err
	}

	chain, peer := oauth2.OpenIDFederationTrustChainFromContext(ctx)

	// A Trust Chain of the request is evidence for that request alone, as anyone can send one.
	supplied := len(chain) != 0

	permitted := isDomainAllowed(id, r.config.AllowedDomainSuffixes)

	if !slices.Contains(r.types(ctx), oauth2.OpenIDFederationRegistrationTypeAutomatic) {
		switch {
		case permitted && r.isUsable(ctx, registration, id):
			return r.newClient(ctx, registration)
		case !supplied && !r.isEntity(ctx, id):
			return nil, errUnknown(id, true, false, "it has no registration and automatic registration is not supported")
		case !permitted:
			return nil, errorsx.WithStack(oauth2.ErrInvalidClient.WithHint(hintEntity).WithDebugf("The host of the Federation Entity %q is not permitted.", id))
		default:
			return nil, errUnregistered(id, "automatic registration is not supported")
		}
	}

	// ASVS v5.0.0-13.2.4: outbound communication should be limited by an allowlist, which this enforces when
	// AllowedDomainSuffixes is set, which is not the default.
	if !permitted {
		return nil, errUnknown(id, true, supplied || r.isEntity(ctx, id), "its host is not permitted")
	}

	if h, err = r.validateHints(ctx, id, chain, peer); err != nil {
		return nil, err
	}

	if client, err = r.serve(ctx, id, registration, supplied, h); !errors.Is(err, errChanged) {
		return client, err
	}

	if registration, err = r.load(ctx, id); err != nil {
		return nil, err
	}

	return r.serve(ctx, id, registration, supplied, h)
}

func (r *Resolver) serve(ctx context.Context, id string, registration *oauth2.OpenIDFederationRegistration, supplied bool, h hints) (client oauth2.Client, err error) {
	usable := r.isUsable(ctx, registration, id)

	if usable && registration.RegistrationType != oauth2.OpenIDFederationRegistrationTypeAutomatic {
		return r.newClient(ctx, registration)
	}

	if registration != nil {
		h = r.renew(ctx, registration, h)
	}

	// The registration is not served once it expired, also when it did while its replacement was awaited.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	if usable {
		if current := r.update(ctx, registration, h); r.isUsable(ctx, current, id) {
			return r.newClient(ctx, current)
		}
	}

	h.replaces = false

	resolved, err := r.resolve(ctx, id, registration != nil, supplied, h)

	switch {
	case err == nil:
		return r.newClient(ctx, resolved)
	case errors.Is(err, errRegistrationType) && r.isExplicit(ctx, registration):
		return nil, errUnregistered(id, "the entity does not support automatic registration")
	default:
		return nil, err
	}
}

// renew reduces the hints of a request for an entity with a stored registration to what the request may decide. The
// IssuedAt of the registration may be ahead of the clock by the ClockSkew of the Options: a 'trust_chain' of the entity
// with an earlier 'iat' is ignored until that time has passed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
func (r *Resolver) renew(ctx context.Context, registration *oauth2.OpenIDFederationRegistration, h hints) (reduced hints) {
	h.fresh = true

	if h.chain == nil {
		return h
	}

	compared := compareIssued(time.Unix(h.chain.Statements[0].IssuedAt, 0), registration)

	if compared < 0 {
		r.report(ctx, errIgnored(registration.ID, "its Entity Configuration is older than that of the stored registration"))

		h.chain, h.valid = nil, false

		return h
	}

	h.replaces = compared > 0 || h.chain.TrustAnchor != registration.TrustAnchor
	h.stored = r.storedKeys(ctx, registration)

	// A later Entity Configuration for the same Trust Anchor is what the request asks to be registered.
	if h.chain.TrustAnchor == registration.TrustAnchor {
		h.issued = registration.IssuedAt
	}

	if r.config.RequireTrustChain {
		return h
	}

	h.anchor = h.chain.TrustAnchor

	if compared > 0 {
		h.configuration = h.chain.Statements[0]
	}

	h.chain = nil

	return h
}

func (r *Resolver) validateHints(ctx context.Context, id string, chain, peer []string) (h hints, err error) {
	if len(peer) != 0 {
		var own *federation.TrustChain

		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, so the peer chain is
		// validated to a configured Trust Anchor.
		if own, err = r.config.Chains.ValidateTrustChain(peer, federation.WithClock(r.provided(ctx))); err != nil {
			if refusal := toRFC6749(err); !oauth2.IsOutermostError(refusal, oauth2.ErrInvalidTrustChain) {
				return hints{}, refusal
			}

			return hints{}, errChain(id, "The 'peer_trust_chain' is not valid: %s.", quote(err))
		}

		// ASVS v5.0.0-9.2.3: a token must be intended for this service, so the peer chain must begin at this
		// authorization server.
		if own.Subject != r.config.Issuer {
			return hints{}, errChain(id, "The 'peer_trust_chain' does not begin at this authorization server.")
		}

		h.anchor = own.TrustAnchor
	}

	if len(chain) == 0 {
		return h, nil
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, so the chain is validated to a
	// configured Trust Anchor.
	validated, verr := r.config.Chains.ValidateTrustChain(chain, federation.WithClock(r.provided(ctx)))
	if verr != nil {
		r.report(ctx, errIgnored(id, quote(verr)))

		return h, nil
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so a chain of another entity is ignored.
	if validated.Subject != id {
		r.report(ctx, errIgnored(id, fmt.Sprintf("it begins at %q", validated.Subject)))

		return h, nil
	}

	if h.anchor != "" && h.anchor != validated.TrustAnchor {
		return hints{}, errChain(id, "The 'peer_trust_chain' and the 'trust_chain' end at different Trust Anchors.")
	}

	h.chain, h.valid = validated, true

	return h, nil
}

func (r *Resolver) update(ctx context.Context, registration *oauth2.OpenIDFederationRegistration, h hints) (current *oauth2.OpenIDFederationRegistration) {
	if !h.replaces {
		return registration
	}

	t := tierChain

	// Anyone can repeat a change of the Trust Anchor, which must not take the share of other Trust Chains.
	if h.chain == nil && h.configuration == nil {
		t = tierUnknown
	}

	// The stored registration is valid whatever the reason is that it was not replaced.
	updated, reached, err := r.share(ctx, registration.ID, h, t, true)
	if reached != "" {
		r.report(ctx, errKept(registration.ID, errLimit(registration.ID, reached)))
	}

	if reached != "" || err != nil {
		return registration
	}

	return updated
}

//nolint:gocyclo
func (r *Resolver) resolve(ctx context.Context, id string, stored, supplied bool, h hints) (registration *oauth2.OpenIDFederationRegistration, err error) {
	t := tierUnknown

	switch {
	case stored:
		t = tierStored
	case h.valid:
		t = tierChain
	}

	answer, at, answered := r.answers.get(id, r.now(ctx))

	if !h.valid {
		if r.config.RequireTrustChain {
			return nil, errUnknown(id, true, supplied || r.isEntity(ctx, id), reasonRequired)
		}

		// ASVS v5.0.0-15.2.2: repeated costly calls must be prevented, so a recent refusal is answered from memory.
		if answered && r.now(ctx).Before(at.Add(answerLifespan(answer))) {
			return nil, errUnknown(id, answer, supplied || r.isEntity(ctx, id), reasonRemembered)
		}

		if refusal, _, refused := r.refusals.get(refusalKey(id, h.anchor), r.now(ctx)); refused {
			return nil, refusal
		}
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	limited := func(limit error) error {
		if answered && !h.valid {
			return errUnknown(id, answer, supplied || r.isEntity(ctx, id), reasonRemembered)
		}

		if !supplied && !stored && !r.isEntity(ctx, id) {
			return errUnknown(id, false, false, "a limit of this authorization server is reached")
		}

		return limit
	}

	var reached string

	if registration, reached, err = r.share(ctx, id, h, t, stored); reached != "" {
		return nil, limited(errLimit(id, reached))
	}

	if errors.Is(err, errDomainLimit) {
		return nil, limited(err)
	}

	if unanswered, ok := errors.AsType[*unansweredError](err); ok {
		return nil, errUnknown(id, unanswered.final, supplied || r.isEntity(ctx, id), unanswered.reason)
	}

	return registration, err
}

func (r *Resolver) share(ctx context.Context, id string, h hints, t tier, stored bool) (registration *oauth2.OpenIDFederationRegistration, reached string, err error) {
	var (
		effective     []string
		configuration string
	)

	if h.chain != nil {
		effective = h.chain.Raw()
	}

	if h.configuration != nil {
		configuration = h.configuration.Compact()
	}

	sum := sha256.Sum256([]byte(strings.Join(append([]string{configuration}, effective...), "\x00")))

	key := fmt.Sprintf("%s\x00%s\x00%t\x00%t\x00%t\x00%s", id, h.anchor, h.fresh, h.replaces, h.keys, sum[:])

	if h.valid {
		if failure, _, failed := r.refusals.get(key, r.now(ctx)); failed {
			return nil, "", failure
		}
	}

	// ASVS v5.0.0-15.4.1: state shared between threads must be accessed under a lock.
	r.mu.Lock()

	shared, ok := r.inflight[key]
	if !ok {
		domain := registrableDomain(id)

		// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: excessive calls to costly functions must be limited, so resolutions are
		// limited for each domain and in total.
		if reached = r.limits.acquire(domain, t, r.now(ctx)); reached != "" {
			r.mu.Unlock()

			return nil, reached, nil
		}

		shared = &resolution{done: make(chan struct{}), stored: stored}

		r.inflight[key] = shared

		// Only the hints which are part of the key reach the shared resolution.
		go r.run(oauth2.WithOpenIDFederationTrustChain(context.WithoutCancel(ctx), effective, nil), shared, key, domain, id, h)
	}

	r.mu.Unlock()

	if h.admitted != nil {
		h.admitted.Store(true)
	}

	timer := time.NewTimer(r.config.ResolutionTimeout + waitGrace)
	defer timer.Stop()

	select {
	case <-shared.done:
		return shared.registration, "", shared.err
	case <-ctx.Done():
		return nil, "", errTemporary("The request ended before the Federation Entity %q was resolved.", id)
	case <-timer.C:
		return nil, "", errTemporary("The Federation Entity %q was not resolved in time.", id)
	}
}

func (r *Resolver) run(ctx context.Context, shared *resolution, key, domain, id string, h hints) {
	var lost []error

	defer func() {
		// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic becomes an error.
		if recovered := recover(); recovered != nil {
			shared.registration, shared.err = nil, errServer("The Federation Entity %q could not be resolved as a panic occurred: %q.", id, fmt.Sprint(recovered))
		}

		if shared.registration == nil && shared.err == nil {
			shared.err = errServer("The Federation Entity %q could not be resolved as the resolution ended without a result.", id)
		}

		if err := r.settle(ctx, shared, key, domain, id, h); err != nil {
			lost = append(lost, err)
		}

		r.mu.Lock()

		delete(r.inflight, key)

		r.mu.Unlock()

		r.limits.release(domain)

		close(shared.done)

		for _, err := range lost {
			r.report(ctx, err)
		}
	}()

	// ASVS v5.0.0-15.2.2: a slow dependency must not exhaust resources, so the resolution has a timeout.
	within, cancel := context.WithTimeout(ctx, r.config.ResolutionTimeout)
	defer cancel()

	// The registrations are counted once there is a slot, so that the limits also bound the queries of the storage. A
	// stored registration has its place: when it is gone by then, the count is made before the new one is written.
	if !shared.stored {
		if shared.err = r.checkDomainLimit(within, id); shared.err != nil {
			return
		}
	}

	a := &admission{registrationType: oauth2.OpenIDFederationRegistrationTypeAutomatic, methods: r.permittedAuthMethods(within, false), lost: &lost}

	if a.chain, a.supplied, shared.err = r.obtain(within, id, h, &lost); shared.err != nil {
		return
	}

	a.keys = h.keys

	shared.registration, shared.err = r.register(within, a)
}

// settle remembers the failure of a resolution, and returns the one which no request is answered with.
func (r *Resolver) settle(ctx context.Context, shared *resolution, key, domain, id string, h hints) (lost error) {
	failure := shared.err

	if failure == nil && h.replaces {
		failure = errUnused(shared.registration, h)
	}

	switch {
	case errors.Is(failure, errDomainLimit), h.valid && !h.replaces && oauth2.IsOutermostError(failure, oauth2.ErrServerError):
		// A failure of this authorization server says nothing about the Trust Chain.
	case h.valid && failure != nil && !errors.Is(failure, errChanged):
		r.refusals.add(key, domain, failure, r.now(ctx))
	case !h.valid && isRefusal(failure):
		r.refusals.add(refusalKey(id, h.anchor), domain, failure, r.now(ctx))
	}

	if h.replaces && failure != nil {
		return errKept(id, failure)
	}

	return nil
}

// errUnused returns why the registration is not the one which the 'trust_chain' of the request asked for.
func errUnused(registration *oauth2.OpenIDFederationRegistration, h hints) error {
	switch supplied := h.supplied(); {
	case h.chain == nil && registration.TrustAnchor != h.anchor:
		return errTemporary("The Entity Configuration which the Federation Entity %q publishes is older than that of the stored registration.", registration.ID)
	case supplied != nil && registration.IssuedAt.Before(time.Unix(supplied.IssuedAt, 0)):
		return errTemporary("The Entity Configuration which the Federation Entity %q publishes is used in place of the later one of the 'trust_chain'.", registration.ID)
	default:
		return nil
	}
}

func (r *Resolver) resolveChain(ctx context.Context, id, compact string, h hints) (chain *federation.TrustChain, err error) {
	opts := []federation.ResolveOption{federation.WithEntityConfiguration(compact)}

	if h.anchor != "" {
		opts = append(opts, federation.WithTrustAnchors(h.anchor))
	}

	if h.fresh {
		opts = append(opts, federation.WithFreshStatements())
	}

	return r.config.Chains.Resolve(ctx, id, append(opts, federation.WithClock(r.provided(ctx)))...)
}

func (r *Resolver) entityConfiguration(ctx context.Context, id string) (compact string, err error) {
	if compact, err = r.config.Chains.EntityConfiguration(ctx, id); err == nil {
		r.remember(ctx, id)

		return compact, nil
	}

	mapped := toRFC6749(err)

	final := oauth2.IsOutermostError(mapped, oauth2.ErrNotFound)

	if !final && !oauth2.IsOutermostError(mapped, oauth2.ErrTemporarilyUnavailable) {
		// The entity answered with an Entity Configuration which is too large.
		if oauth2.IsOutermostError(mapped, oauth2.ErrInvalidTrustChain) {
			r.remember(ctx, id)
		}

		return "", mapped
	}

	if !r.isEntity(ctx, id) {
		r.answers.add(id, registrableDomain(id), final, r.now(ctx))

		return "", &unansweredError{final: final, reason: quote(err)}
	}

	return "", errUnknown(id, final, true, quote(err))
}

func (r *Resolver) prune(ctx context.Context) {
	now := r.now(ctx)

	at := r.pruneAt.Load()

	// ASVS v5.0.0-15.4.2: a check and the action which depends on it must be atomic, so one caller wins the compare and
	// swap.
	if now.UnixNano() < at || !r.pruneAt.CompareAndSwap(at, now.Add(pruneInterval).UnixNano()) {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pruneInterval)
		defer cancel()

		// An expired registration is evidence that its identifier is a Federation Entity, and is what an old Trust Chain
		// is recognized by.
		// ASVS v5.0.0-14.2.7: outdated data must be deleted automatically, so expired registrations are deleted.
		if err := r.config.Storage.DeleteExpiredOpenIDFederationRegistrations(ctx, now.Add(-evidenceLifespan)); err != nil {
			r.report(ctx, fmt.Errorf("oidfed: the expired registrations were not deleted: %w", oauth2.ErrorToDebugRFC6749Error(err)))
		}
	}()
}

func (r *Resolver) load(ctx context.Context, id string) (registration *oauth2.OpenIDFederationRegistration, err error) {
	if registration, err = r.config.Storage.GetOpenIDFederationRegistration(ctx, id); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
			return nil, nil
		}

		return nil, errStorage(ctx, err, id, "read")
	}

	if registration == nil || registration.ID != id {
		return nil, nil
	}

	r.remember(ctx, id)

	return registration, nil
}

func (r *Resolver) isUsable(ctx context.Context, registration *oauth2.OpenIDFederationRegistration, id string) (usable bool) {
	// ASVS v5.0.0-9.1.3, v5.0.0-9.2.1: a token is only accepted within its validity period and from a trusted source,
	// so a stored registration is not used after it expired or once its Trust Anchor is not configured.
	if registration == nil || registration.ID != id || !r.now(ctx).Before(r.expiry(registration)) ||
		!slices.Contains(r.types(ctx), registration.RegistrationType) || !slices.Contains(r.config.Chains.TrustAnchors(), registration.TrustAnchor) {
		return false
	}

	if registration.RegistrationType != oauth2.OpenIDFederationRegistrationTypeAutomatic {
		return true
	}

	_, err := r.bounded(ctx, registration)

	return err == nil
}

func (r *Resolver) isExplicit(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (explicit bool) {
	return registration != nil && registration.RegistrationType == oauth2.OpenIDFederationRegistrationTypeExplicit &&
		slices.Contains(r.types(ctx), oauth2.OpenIDFederationRegistrationTypeExplicit)
}

func (r *Resolver) expiry(registration *oauth2.OpenIDFederationRegistration) (expires time.Time) {
	if bound := registration.RegisteredAt.Add(r.config.MaxLifespan); bound.Before(registration.ExpiresAt) {
		return bound
	}

	return registration.ExpiresAt
}

func (r *Resolver) report(ctx context.Context, err error) {
	if err == nil || r.config.OnError == nil {
		return
	}

	// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic of the error callback does not
	// end the process.
	defer func() { _ = recover() }()

	r.config.OnError(ctx, err)
}

func (r *Resolver) types(ctx context.Context) (types []string) {
	return r.config.RegistrationTypes.GetOpenIDFederationClientRegistrationTypes(ctx)
}

func (r *Resolver) checkDomainLimit(ctx context.Context, id string) (err error) {
	if r.config.MaxRegistrationsPerDomain <= 0 {
		return nil
	}

	var count int

	if count, err = r.config.Storage.CountOpenIDFederationRegistrations(ctx, registrableDomain(id)); err != nil {
		return errStorage(ctx, err, id, "counted")
	}

	// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: the creation of garbage data must be limited, so the registrations stored for
	// one domain are limited.
	if count >= r.config.MaxRegistrationsPerDomain {
		return errTemporaryCause(errDomainLimit, "The Federation Entity %q was not registered as the limit of %d registrations stored for its domain is reached.", id, r.config.MaxRegistrationsPerDomain)
	}

	return nil
}

func (r *Resolver) remember(ctx context.Context, id string) {
	r.evidence.add(id, registrableDomain(id), true, r.now(ctx))
	r.answers.remove(id)
}

func (r *Resolver) isEntity(ctx context.Context, id string) (entity bool) {
	_, _, entity = r.evidence.get(id, r.now(ctx))

	return entity
}

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() (now time.Time) {
	return c.now
}

func (c fixedClock) NowUTC() (now time.Time) {
	return c.now.UTC()
}

func (r *Resolver) clockOf(ctx context.Context) (c clock.Clock) {
	if r.config.Clock != nil {
		return clock.GetClock(ctx, r.config.Clock)
	}

	return r.clock
}

func (r *Resolver) provided(ctx context.Context) (provided clock.Clock) {
	if r.config.Clock == nil {
		return nil
	}

	return clock.GetClock(ctx, r.config.Clock)
}

func (r *Resolver) now(ctx context.Context) (now time.Time) {
	return r.clockOf(ctx).Now()
}

func (r *Resolver) options(ctx context.Context) (opts *federation.Options) {
	opts = r.config.Chains.Options()

	opts.Clock = r.clockOf(ctx)

	return opts
}

func answerLifespan(final bool) (lifespan time.Duration) {
	if final {
		return absentLifespan
	}

	return unavailableLifespan
}

type unansweredError struct {
	final  bool
	reason string
}

func (e *unansweredError) Error() (message string) {
	return e.reason
}

func compareIssued(issued time.Time, registration *oauth2.OpenIDFederationRegistration) (compared int) {
	// The time of an explicit registration is that of its request.
	if registration.RegistrationType != oauth2.OpenIDFederationRegistrationTypeAutomatic {
		return 0
	}

	return issued.Compare(registration.IssuedAt)
}

func refusalKey(id, anchor string) (key string) {
	return id + "\x00" + anchor
}

func isRefusal(err error) (refusal bool) {
	return oauth2.IsOutermostError(err, oauth2.ErrInvalidTrustChain) || oauth2.IsOutermostError(err, oauth2.ErrInvalidTrustAnchor) || oauth2.IsOutermostError(err, oauth2.ErrInvalidMetadata)
}

type quotedError struct {
	cause error
}

func (e *quotedError) Error() (message string) {
	return quote(e.cause)
}

func (e *quotedError) Unwrap() (cause error) {
	return e.cause
}

type sectorIdentifierConfig struct {
	client *resilient.Client
}

func (c *sectorIdentifierConfig) GetHTTPClient(context.Context) (client *resilient.Client) {
	return c.client
}

// The HTTP client already refuses special-use addresses, so it is used as it is.
func (c *sectorIdentifierConfig) GetDisableSpecialUseAddressGuard(context.Context) (disable bool) {
	return true
}

func (c *sectorIdentifierConfig) GetSpecialUseAddressGuardAllowedNetworks(context.Context) (networks []*net.IPNet) {
	return nil
}

type sectorIdentifierValidator struct{}

func (sectorIdentifierValidator) ValidateClientRegistrationMetadata(_ context.Context, _ oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.SectorIdentifierURI == "" {
		return nil
	}

	// ASVS v5.0.0-2.2.1: input must be validated, so a value which this server can not validate is refused.
	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The %q value %q is not supported as it cannot be validated by this authorization server.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI))
}

// toRFC6749 returns the error of package oauth2 for an error of package federation. ErrNotFound and
// ErrTemporarilyUnavailable have the error as their debug text and not as their cause, as oauth2.GetClient decides by
// the causes of these two.
func toRFC6749(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return errTemporary("The resolution of the Federation Entity ended: %s.", quote(err))
	}

	e, ok := errors.AsType[*federation.Error](err)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebug(quote(err)))
	}

	var rfc *oauth2.RFC6749Error

	switch e.Code {
	case federation.ErrNotFound.Code, federation.ErrInvalidRequest.Code:
		return errorsx.WithStack(oauth2.ErrNotFound.WithDebug(quote(err)))
	case federation.ErrTemporarilyUnavailable.Code:
		return errTemporary("%s", quote(err))
	case federation.ErrInvalidTrustChain.Code:
		rfc = oauth2.ErrInvalidTrustChain.WithHint(hintEntity)
	case federation.ErrInvalidTrustAnchor.Code:
		rfc = oauth2.ErrInvalidTrustAnchor.WithHint(hintEntity)
	case federation.ErrInvalidMetadata.Code:
		rfc = oauth2.ErrInvalidMetadata.WithHint(hintEntity)
	default:
		rfc = oauth2.ErrServerError
	}

	return errorsx.WithStack(rfc.WithWrap(err).WithDebug(quote(err)))
}

func refused(id string, err error) error {
	if err = toRFC6749(err); oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		return errUnknown(id, true, true, debugText(err))
	}

	return err
}

func errHook(err error, fallback *oauth2.RFC6749Error, message, id string) error {
	if failure := hookFailure(err); failure != nil {
		return failure
	}

	return errorsx.WithStack(fallback.WithHint(hintEntity).WithWrap(err).WithDebugf(message+": %s.", id, quote(err)))
}

func hookFailure(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return toRFC6749(err)
	}

	if e, ok := errors.AsType[*federation.Error](err); ok {
		switch e.Code {
		case federation.ErrTemporarilyUnavailable.Code, federation.ErrInvalidMetadata.Code, federation.ErrInvalidTrustAnchor.Code, federation.ErrServerError.Code:
			return toRFC6749(err)
		}

		return nil
	}

	rfc, _ := oauth2.AsRFC6749Error(err)
	if rfc == nil {
		return nil
	}

	switch {
	case oauth2.IsOutermostError(rfc, oauth2.ErrTemporarilyUnavailable):
		return errTemporary("%s", quote(err))
	case oauth2.IsOutermostError(rfc, oauth2.ErrInvalidTrustChain), oauth2.IsOutermostError(rfc, oauth2.ErrInvalidTrustAnchor), oauth2.IsOutermostError(rfc, oauth2.ErrInvalidMetadata), oauth2.IsOutermostError(rfc, oauth2.ErrServerError):
		return err
	default:
		return nil
	}
}

func errUnknown(id string, final, evidence bool, reason string) error {
	debug := fmt.Sprintf("The client identifier %q was not resolved through OpenID Federation: %s.", id, strings.TrimSuffix(reason, "."))

	switch {
	case final && evidence:
		return errorsx.WithStack(oauth2.ErrInvalidTrustChain.WithHint(hintEntity).WithDebug(debug))
	case final:
		return errorsx.WithStack(oauth2.ErrNotFound.WithDebug(debug))
	case evidence:
		return errTemporary("%s", debug)
	default:
		return errorsx.WithStack(oauth2.ErrTemporarilyUnavailable.WithHint(hintEntity).WithDebug(debug).WithWrap(oauth2.ErrNotFound.WithDebug(debug)))
	}
}

func errUnregistered(id, reason string) error {
	return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint(hintRegister).WithDebugf("The Federation Entity %q has no registration which is usable and has to register by an explicit request, as %s.", id, reason))
}

func errChain(id, debug string, args ...any) error {
	return errorsx.WithStack(oauth2.ErrInvalidTrustChain.WithHint(hintEntity).WithDebugf("The request of the Federation Entity %q is refused. "+debug, append([]any{id}, args...)...))
}

func errMetadata(cause error, debug string, args ...any) error {
	if cause == nil {
		cause = &detailError{text: fmt.Sprintf(debug, args...)}
	}

	return errorsx.WithStack(oauth2.ErrInvalidMetadata.WithHint(hintEntity).WithWrap(cause).WithDebugf(debug, args...))
}

// detailError is a cause which the entity may read: it has only what the entity sent.
type detailError struct {
	text  string
	cause error
}

func (e *detailError) Error() (message string) {
	return e.text
}

func (e *detailError) Unwrap() (cause error) {
	return e.cause
}

func errTemporary(debug string, args ...any) error {
	return errorsx.WithStack(oauth2.ErrTemporarilyUnavailable.WithHint(hintEntity).WithDebugf(debug, args...))
}

func errTemporaryCause(cause error, debug string, args ...any) error {
	return errorsx.WithStack(oauth2.ErrTemporarilyUnavailable.WithHint(hintEntity).WithWrap(cause).WithDebugf(debug, args...))
}

func errLimit(id, reached string) error {
	return errTemporary("The Federation Entity %q was not resolved as the limit of %s is reached.", id, reached)
}

func errIgnored(id, reason string) error {
	return fmt.Errorf("oidfed: the 'trust_chain' of the request for the Federation Entity %q is not used: %s", id, reason)
}

func errKept(id string, err error) error {
	return fmt.Errorf("oidfed: the registration of the Federation Entity %q was not replaced by one from the 'trust_chain' of the request: %w", id, oauth2.ErrorToDebugRFC6749Error(err))
}

func errServer(debug string, args ...any) error {
	return errorsx.WithStack(oauth2.ErrServerError.WithDebugf(debug, args...))
}

func errStorage(ctx context.Context, err error, id, operation string) error {
	if ctx.Err() != nil {
		return errTemporary("The registration of the Federation Entity %q could not be %s in time: %s.", id, operation, quote(err))
	}

	return errServer("The registration of the Federation Entity %q could not be %s: %s.", id, operation, quote(err))
}

func quote(err error) (text string) {
	return strconv.Quote(debugText(err))
}

func debugText(err error) (text string) {
	if _, ok := oauth2.AsRFC6749Error(err); ok {
		return oauth2.ErrorToDebugRFC6749Error(err).Error()
	}

	return err.Error()
}

var (
	_ oauth2.OpenIDFederationClientResolver              = (*Resolver)(nil)
	_ oauth2.OpenIDFederationReservedIdentifiersProvider = (*Resolver)(nil)
)
