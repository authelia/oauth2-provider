// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-resilient/resilient"
	"golang.org/x/net/idna"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// IsOpenIDFederationEntityIdentifier reports whether id is an Entity Identifier: a URL which uses the https scheme, has
// a host component and has no query or fragment component. An identifier is also refused when it has a userinfo
// component, a host with a character which is not ASCII, a percent-encoded octet or an IPv6 zone, a port which is empty
// or is not a number from 1 to 65535, or is not written as the net/url package serializes it. The case of the host is
// not compared.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func IsOpenIDFederationEntityIdentifier(id string) (ok bool) {
	u, err := url.Parse(id)
	if err != nil {
		return false
	}

	switch {
	// ASVS v5.0.0-12.2.1, v5.0.0-1.2.2: External services must use TLS and only safe URL schemes. An Entity Identifier
	// must use https, without user information.
	case u.Scheme != consts.SchemeHTTPS, u.Hostname() == "", u.User != nil:
		return false
	// ASVS v5.0.0-1.3.6: A URL which is requested must be validated for dangerous characters. The host must be plain
	// ASCII and the port a valid number.
	case !isOpenIDFederationPlainHost(u.Host), !isOpenIDFederationPort(u):
		return false
	case u.RawQuery != "", u.ForceQuery, strings.Contains(id, "#"):
		return false
	}

	// ASVS v5.0.0-1.5.3: URL parsers must agree. The identifier must be exactly what the parser serializes, so that two
	// readings of it are not possible.
	return u.String() == id
}

func isOpenIDFederationPlainHost(host string) (plain bool) {
	for i := range len(host) {
		if c := host[i]; c <= ' ' || c >= utf8.RuneSelf || c == '%' {
			return false
		}
	}

	return true
}

func isOpenIDFederationPort(u *url.URL) (valid bool) {
	port := u.Port()

	if port == "" {
		return !strings.HasSuffix(u.Host, ":")
	}

	number, err := strconv.ParseUint(port, 10, 16)

	return err == nil && number != 0
}

// OpenIDFederationClientResolver resolves an Entity Identifier which is not a registered client to a Client.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
type OpenIDFederationClientResolver interface {
	// ResolveOpenIDFederationClient returns the client of the registration of the Entity Identifier id. The client
	// must have the identifier id, implement OpenIDFederationClient with the registration type of the registration, and
	// not report IsClientIDMetadataDocumentClient.
	//
	// The registration type must be one of those GetOpenIDFederationClientRegistrationTypes returns, and a client is
	// not built from a stored registration of another type, which is ignored. Without
	// OpenIDFederationRegistrationTypeAutomatic only a stored registration is returned and no request is sent.
	//
	// An error has one of three outcomes. The first RFC6749Error of its chain, as AsRFC6749Error finds it, decides. The
	// errors named here are those of this package: an error of another type with the same code is not recognized.
	//
	// Not found: id is not a Federation Entity. There is no evidence that it is one, and the request for its Entity
	// Configuration had a final answer which is not one, such as a 404 or 410 status, or no request may be sent.
	// GetClient goes on to resolve id as a Client ID Metadata Document. The error is ErrNotFound, and its chain has
	// none of ErrInvalidTrustChain, ErrInvalidTrustAnchor, ErrInvalidMetadata, ErrTemporarilyUnavailable,
	// context.Canceled and context.DeadlineExceeded:
	//
	//	return nil, ErrNotFound.WithWrap(err)
	//
	// Undetermined: there is no evidence that id is a Federation Entity, and no usable answer was obtained, as with a
	// connection which fails, a timeout, or a 403, 429 or 5xx status, or no request was sent as a limit of the resolver
	// is reached. GetClient goes on to resolve id as a Client ID
	// Metadata Document, and returns this error when that does not apply to id or does not find it. The error is
	// ErrTemporarilyUnavailable which wraps ErrNotFound, is not joined with another error, and has none of
	// ErrInvalidTrustChain, ErrInvalidTrustAnchor and ErrInvalidMetadata in its chain:
	//
	//	return nil, ErrTemporarilyUnavailable.WithWrap(ErrNotFound.WithWrap(err))
	//
	// Refused: id is known to be a Federation Entity and is not trusted, has to register again or could not be resolved,
	// which includes a limit of the resolver that is reached for it, or the failure is one of this authorization server,
	// such as its storage. Every other error has this outcome, and ends the lookup. An entity which is not trusted is
	// ErrInvalidTrustChain, ErrInvalidTrustAnchor or ErrInvalidMetadata, and a failure which another attempt may not have
	// is ErrTemporarilyUnavailable without ErrNotFound as its cause. An entity without a usable registration which can
	// only register by an Explicit Registration request is ErrInvalidClient, whose hint is part of the answer of each
	// endpoint and says so, unless the entity is not permitted to register: no Trust Chain was evaluated. That is every
	// entity without OpenIDFederationRegistrationTypeAutomatic, and otherwise one with a stored explicit registration
	// whose metadata was obtained and does not have that type. With OpenIDFederationRegistrationTypeAutomatic, an entity
	// whose explicit registration is expired and which publishes nothing is ErrInvalidTrustChain, as any other which is
	// known and can not be resolved. The ErrInvalidClient has none of the other errors named here in its chain:
	//
	//	return nil, ErrInvalidTrustChain.WithWrap(err)
	//	return nil, ErrTemporarilyUnavailable.WithWrap(err)
	//	return nil, ErrInvalidClient.WithHint("The client has to register again.")
	//
	// The evidence that id is a Federation Entity is any of: a stored registration of id, also one which is expired
	// or of a type which is not configured; an Entity Configuration of id obtained within a period the resolver
	// remembers it for, trusted or not; a 'trust_chain' of the request, as OpenIDFederationTrustChainFromContext
	// returns it, for that request only; and an Entity Configuration of id obtained in this attempt. One is remembered
	// only when it was retrieved from the configuration endpoint of id. It is not remembered for an Explicit Registration
	// request which none of its keys signed, nor for a request with a valid 'trust_chain': the client of a Client ID
	// Metadata Document would otherwise be refused from then on, and anyone can send a 'trust_chain', also the one of the
	// entity itself, whose statements are public. The 'trust_chain' is never remembered either, also when it was validated,
	// as any member of a federation can make one which names another party. An entity with an Entity Configuration is never
	// undetermined: it could otherwise avoid the refusal of an untrusted entity by not answering, and be a client by its
	// Client ID Metadata Document without a Trust Chain. An entity which was not seen before has no evidence: while a limit
	// is reached it is the client of its Client ID Metadata Document when it publishes one, for that lookup only, so a
	// limit must not be remembered as an answer about id.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.5
	ResolveOpenIDFederationClient(ctx context.Context, id string) (client Client, err error)
}

// OpenIDFederationConfigProvider is the optional provider which enables OpenID Federation client registration. A
// client is not resolved through OpenID Federation when the Configurator does not implement it, the resolver is nil,
// or the registration types include neither OpenIDFederationRegistrationTypeAutomatic nor
// OpenIDFederationRegistrationTypeExplicit. Nothing reports a Configurator which does not implement it: one which wraps
// another has to forward each of its methods, and those of OpenIDFederationReservedIdentifiersProvider.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type OpenIDFederationConfigProvider interface {
	// GetOpenIDFederationClientResolver returns the resolver, or nil when no client is resolved through OpenID
	// Federation.
	GetOpenIDFederationClientResolver(ctx context.Context) (resolver OpenIDFederationClientResolver)

	// GetOpenIDFederationHTTPClient returns the HTTP client used for a request to a URL which a client registered
	// through OpenID Federation chose. It must refuse to connect to a special-use address, also when a redirect leads
	// to it, see NewSpecialUseAddressGuardedHTTPClient. The request fails when it is nil or has no HTTPClient, and when
	// it evidently connects to every address: it has no Transport, or an [http.Transport] with a Proxy or without a
	// function which dials.
	//
	// It is used for a client which implements OpenIDFederationClient whatever else is configured. As a wrapped or
	// stored client may have only its identifier, it is also used for every other client whose identifier is an Entity
	// Identifier, including an ordinary registered client, while this provider returns a resolver, a registration type,
	// an HTTP client or a JWKS fetcher. The exceptions are a client which reports IsClientIDMetadataDocumentClient, and
	// a Client Identifier URL while Client ID Metadata Documents are resolved, which have the fetchers of those.
	//
	// The push of a Security Event Token has no HTTP client for Client ID Metadata Documents, as a client of such a
	// document does not manage streams. It uses this HTTP client for a Client Identifier URL which is an Entity
	// Identifier also while Client ID Metadata Documents are resolved, see SSFConfig.
	//
	// A cache which it has from resilient.WithETagCache with resilient.WithFreshness answers without a request while a
	// response in it is fresh, also when a refresh is forced.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	GetOpenIDFederationHTTPClient(ctx context.Context) (client *resilient.Client)

	// GetOpenIDFederationJWKSFetcherStrategy returns the strategy used to fetch the 'jwks_uri' of the clients
	// GetOpenIDFederationHTTPClient is used for. It must refuse to connect to a special-use address, also when a redirect
	// leads to it. Such a fetch fails when it is nil. It is GetClientJWKSFetcherStrategy of the Configurator which selects
	// it, and a Configurator with its own must do the same.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
	GetOpenIDFederationJWKSFetcherStrategy(ctx context.Context) (strategy jwt.JWKSFetcherStrategy)

	// GetOpenIDFederationClientRegistrationTypes returns the supported client registration types, each of which is
	// OpenIDFederationRegistrationTypeAutomatic or OpenIDFederationRegistrationTypeExplicit. They are published as
	// 'client_registration_types_supported'. A client whose registration type is not one of them is not resolved.
	//
	// With any type the authorization server metadata is not built without a resolver, an HTTP client and a JWKS
	// fetcher, or with another type. The FederationRegistration of the EndpointURLs is required with
	// OpenIDFederationRegistrationTypeExplicit and refused without it, and is an 'https' URL without a fragment
	// component. The 'jwks_uri' must be an 'https' URL when there is one. Without a type nothing of this provider is
	// published.
	//
	// OpenIDFederationRegistrationTypeAutomatic requires that the token endpoint accepts 'self_signed_tls_client_auth',
	// which needs RFC 8705 to be enabled, or 'private_key_jwt' with an asymmetric client assertion algorithm. The
	// authorization server metadata is not built otherwise. When no asymmetric algorithm is accepted for a Request
	// Object, a client which registers automatically can only use a Pushed Authorization Request.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	GetOpenIDFederationClientRegistrationTypes(ctx context.Context) (types []string)

	// GetOpenIDFederationMetadata returns the informational metadata, the 'signed_jwks_uri' and the 'jwks' which are
	// published with the registration types, or nil for none. The authorization server metadata is not built when its
	// registration types or registration endpoint are set to other values than those which are configured, the
	// 'signed_jwks_uri' is not an 'https' URL, or the 'jwks' has a key which is not a valid public key, no key which
	// federation.ParseJWKS keeps, or an encryption key and a key without a 'use'. A key without a 'use' is an encryption
	// key by its 'key_ops' or its 'alg', and is accepted when every key without a 'use' is an encryption key and no key
	// is a signing key. The keys of the 'jwks' and of the 'signed_jwks_uri' should be those of the 'jwks_uri'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2
	GetOpenIDFederationMetadata(ctx context.Context) (metadata *OpenIDFederationMetadata)
}

// OpenIDFederationReservedIdentifiersProvider is the optional provider of the Entity Identifiers which are never
// resolved as a client: those of the Trust Anchors and of the superiors of this authorization server. The configuration
// and the OpenIDFederationClientResolver may both implement it. The *oidfed.Resolver does for its Trust Anchors, so
// that the configuration only has to return the other superiors.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
type OpenIDFederationReservedIdentifiersProvider interface {
	// GetOpenIDFederationReservedIdentifiers returns the Entity Identifiers which are never resolved as a client.
	GetOpenIDFederationReservedIdentifiers(ctx context.Context) (identifiers []string)
}

// OpenIDFederationClient is implemented by a client registered through OpenID Federation. A type which wraps such a
// client must forward GetOpenIDFederationRegistrationType, and should forward the optional interfaces of the client.
//
// Only the clients and the types the operator lists for such a client are permitted, and none without a list: a token
// issued to it is exchanged only by the clients of GetTokenExchangePermittedClientIDs of
// rfc8693.TokenExchangePermittedClientsClient, and it requests only the authorization details types of
// GetAuthorizationDetailsTypes. A wrapper which does not forward one of these permits none.
//
// A client a storage returns with a request may be of another type. While OpenID Federation is configured, see
// IsOpenIDFederationConfigured, a client with an Entity Identifier as its identifier is therefore resolved again by
// GetClient when a token issued to it is exchanged, and requests no authorization details type without a list.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type OpenIDFederationClient interface {
	Client

	// GetOpenIDFederationRegistrationType returns OpenIDFederationRegistrationTypeAutomatic or
	// OpenIDFederationRegistrationTypeExplicit.
	GetOpenIDFederationRegistrationType() (registration string)
}

// OpenIDFederationRegistration is the registration of a client through OpenID Federation and its lifetime.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
type OpenIDFederationRegistration struct {
	// ID is the client identifier, which is the Entity Identifier of the client.
	ID string `json:"id"`

	// RegistrationType is OpenIDFederationRegistrationTypeAutomatic or OpenIDFederationRegistrationTypeExplicit.
	RegistrationType string `json:"registration_type"`

	// TrustAnchor is the Entity Identifier of the Trust Anchor of the Trust Chain.
	TrustAnchor string `json:"trust_anchor"`

	// TrustChain is the Entity Statements of the Trust Chain the registration was made with, from the client to the
	// Trust Anchor.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4
	TrustChain []string `json:"trust_chain"`

	// Metadata is the metadata of the client after the metadata policies of the Trust Chain and the restrictions of
	// this authorization server were applied.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4
	Metadata *ClientRegistrationMetadata `json:"metadata"`

	// Domain is the domain the registration counts against for a limit on the registrations stored for one domain.
	Domain string `json:"domain"`

	// IssuedAt is the 'iat' of the Entity Configuration of the client in the Trust Chain.
	IssuedAt time.Time `json:"issued_at"`

	// RequestedAt is the 'iat' of the last Explicit Registration request the client was registered by, also after an
	// automatic registration replaced that registration, and is zero when there was none. A request which was not issued
	// later is one which is sent again.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	RequestedAt time.Time `json:"requested_at"`

	// ClientSecretDigest is the digest of the client secret, in the form the strategy which builds the client reads. It is
	// empty for a client without a secret, which is every client of an automatic registration. The secret itself is never
	// part of the registration.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	ClientSecretDigest string `json:"client_secret_digest,omitempty"`

	// RegisteredAt is the time the registration was made.
	RegisteredAt time.Time `json:"registered_at"`

	// ExpiresAt is the time after which the registration is not used, which is not after the expiration time of the
	// Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	ExpiresAt time.Time `json:"expires_at"`

	// Version is the version of the stored registration, which the storage sets. It is zero for one which is not
	// stored. See OpenIDFederationStorage.
	Version uint64 `json:"version"`
}

// OpenIDFederationStorage persists the registrations of clients through OpenID Federation by Entity Identifier. It is
// separate from ClientManager so that a client registered through OpenID Federation is never a registered client. A
// registration is the unit which is stored: a storage must return every member except the Version as it was given, and
// must not serve one registration from the members of two.
//
// A storage which keeps the identifier of the client of a session, and reads the client again when it reads the
// session, must read it with GetClient: the GetClient of a ClientManager does not find the client of a registration,
// and the session of that client is then not found.
//
// An SQL storage needs a unique index on the ID, and an index each on the Domain, which is counted for every
// resolution of an entity which is not stored, and on the ExpiresAt, by which the expired ones are removed.
//
// SetOpenIDFederationRegistration is a conditional write, so that of two instances which register an entity at the same
// time the slower one does not put an older registration over a newer one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
type OpenIDFederationStorage interface {
	// GetOpenIDFederationRegistration returns the registration for id, or an error matching ErrNotFound when none is
	// stored. The identifier is compared as a string, without normalization. A registration whose ExpiresAt has
	// passed is returned as it is stored until it is removed: it is not a client, and is what an old Trust Chain of
	// the entity is recognized by. A storage which removes a registration by itself keeps it for at least 24 hours
	// after its ExpiresAt. A failure of the storage must not be an error matching ErrNotFound.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-16
	GetOpenIDFederationRegistration(ctx context.Context, id string) (registration *OpenIDFederationRegistration, err error)

	// SetOpenIDFederationRegistration stores the registration for registration.ID as one operation and gives it a new
	// Version, provided the Version of the given registration is the stored one, or is zero and none is stored. It returns
	// an error matching ErrSerializationFailure when it is not, also when the Version is not zero and none is stored, and
	// the stored registration is then unchanged. It does not change the given registration.
	//
	// The write is done again after an error matching ErrSerializationFailure, which must therefore mean that nothing
	// was written: a failure of which that is not known, such as a connection which was lost during the commit, is
	// another error. After such an error, or a write which ends after the context, the registration may be stored
	// although the entity is told that it failed.
	//
	// An INSERT statement which does nothing on a conflict of the identifier, for zero, and an UPDATE statement
	// conditional on the identifier and the version, for any other Version, do this in one statement each: the condition
	// was not met when no row is affected. A Version is never zero, and must not be one which another registration of the
	// identifier had before, also when that was removed, such as the next value of a sequence.
	//
	// The next GetOpenIDFederationRegistration must return the registration which a refused write met, so that neither
	// may be part of a longer transaction which keeps an earlier view of the stored data.
	SetOpenIDFederationRegistration(ctx context.Context, registration *OpenIDFederationRegistration) (err error)

	// DeleteOpenIDFederationRegistration removes the registration for id. It returns nil when no registration exists.
	//
	// The registration is also what an Explicit Registration request that is sent again is recognized by. Once it is
	// removed, the request which made it registers the entity again, with a new client secret, until 24 hours after its
	// 'iat' or until it expires, and with OpenIDFederationRegistrationTypeAutomatic the next lookup can register it. An
	// entity is kept out by the configuration of the resolver and not by this, such as the Policy or the
	// AllowedDomainSuffixes of the *oidfed.Resolver. A resolution which was in progress when the Policy changed can store
	// the registration again, so that it is removed once more after the ResolutionTimeout.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	DeleteOpenIDFederationRegistration(ctx context.Context, id string) (err error)

	// DeleteExpiredOpenIDFederationRegistrations removes every registration whose ExpiresAt is before the given time.
	// A registration is only removed when its ExpiresAt is before the given time at the moment it is removed, so a
	// registration replaced concurrently, by this or another instance, is kept.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	DeleteExpiredOpenIDFederationRegistrations(ctx context.Context, before time.Time) (err error)

	// CountOpenIDFederationRegistrations returns the number of stored registrations whose Domain is domain, expired or
	// not. The count may be stale when another instance stores a registration, so a limit which uses it is not exact.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	CountOpenIDFederationRegistrations(ctx context.Context, domain string) (count int, err error)
}

type openIDFederationTrustChainKey struct{}

type openIDFederationTrustChains struct {
	chain, peer []string
}

// WithOpenIDFederationTrustChain returns a context which carries copies of the 'trust_chain' and 'peer_trust_chain'
// values of a request. Neither is verified: each is a hint, taken from a JWS header before its signature is checked,
// which must be validated against the configured Trust Anchors before any statement in it is relied upon.
//
// The values of a request are read when the header and the payload of its Request Object each have at most 1769472
// bytes, which is two Trust Chains of 13 statements of 65536 bytes and as much as one statement for the rest. A
// 'trust_chain' which is not an array of 1 to 13 strings which are not empty is left out. A 'peer_trust_chain' member
// which is present and is not such an array is given as a Trust Chain of one empty statement, which is not valid, so
// that a resolver which validates the 'peer_trust_chain' refuses the request.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
func WithOpenIDFederationTrustChain(ctx context.Context, chain, peer []string) (out context.Context) {
	return context.WithValue(ctx, openIDFederationTrustChainKey{}, &openIDFederationTrustChains{chain: slices.Clone(chain), peer: slices.Clone(peer)})
}

// OpenIDFederationTrustChainFromContext returns copies of the 'trust_chain' and 'peer_trust_chain' values that
// WithOpenIDFederationTrustChain put on the context, each nil when it is absent or empty. Neither is verified: each
// must be validated against the configured Trust Anchors before any statement in it is relied upon. A
// 'peer_trust_chain' of one empty statement stands for one which could not be read, and refuses the request.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
func OpenIDFederationTrustChainFromContext(ctx context.Context) (chain, peer []string) {
	chains, ok := ctx.Value(openIDFederationTrustChainKey{}).(*openIDFederationTrustChains)
	if !ok || chains == nil {
		return nil, nil
	}

	if len(chains.chain) != 0 {
		chain = slices.Clone(chains.chain)
	}

	if len(chains.peer) != 0 {
		peer = slices.Clone(chains.peer)
	}

	return chain, peer
}

func getOpenIDFederationClient(ctx context.Context, config any, id string, missing error) (client Client, final bool, err error) {
	provider, ok := config.(OpenIDFederationConfigProvider)
	if !ok {
		return nil, false, missing
	}

	types := provider.GetOpenIDFederationClientRegistrationTypes(ctx)

	if !slices.Contains(types, OpenIDFederationRegistrationTypeAutomatic) && !slices.Contains(types, OpenIDFederationRegistrationTypeExplicit) {
		return nil, false, missing
	}

	resolver := provider.GetOpenIDFederationClientResolver(ctx)

	// ASVS v5.0.0-2.2.1: Input must have the expected structure. Only a valid Entity Identifier is resolved.
	if reflection.IsNil(resolver) || !IsOpenIDFederationEntityIdentifier(id) {
		return nil, false, missing
	}

	if p, ok := config.(IssuerProvider); !ok || p.GetIssuer(ctx) == "" {
		return nil, true, errorsx.WithStack(ErrServerError.WithDebugf("The client identifier '%s' was not resolved through OpenID Federation as no issuer is configured.", id))
	}

	if err = ValidateOpenIDFederationClientIdentifier(ctx, config, resolver, id); err != nil {
		return nil, true, err
	}

	if client, err = resolver.ResolveOpenIDFederationClient(ctx, id); err != nil {
		if isOpenIDFederationNotFound(err) || isOpenIDFederationUndetermined(err) {
			return nil, false, err
		}

		return nil, true, openIDFederationLookupFailure(err)
	}

	// ASVS v5.0.0-8.2.1: The identity of a client must be certain. A resolver can not return another client than the
	// one requested.
	if err = checkOpenIDFederationClient(client, id); err != nil {
		return nil, true, err
	}

	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. A client of a registration type which is not
	// configured is refused.
	if !slices.Contains(types, jwt.OpenIDFederationRegistrationType(client)) {
		return nil, true, missing
	}

	return client, true, nil
}

// ValidateOpenIDFederationClientIdentifier returns ErrInvalidClient when GetClient never resolves id through OpenID
// Federation: it is not an Entity Identifier, its host is not a domain name or an IP address in its usual form, or it is
// the identifier of this authorization server or of a party it trusts. The config is the one which is given to
// GetClient, and the resolver its OpenIDFederationClientResolver. It is for an endpoint which registers a client under an
// identifier that the request names.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func ValidateOpenIDFederationClientIdentifier(ctx context.Context, config any, resolver OpenIDFederationClientResolver, id string) (err error) {
	switch {
	// ASVS v5.0.0-2.2.1: Input must have the expected structure. The identifier must be a valid Entity Identifier.
	case !IsOpenIDFederationEntityIdentifier(id):
		return errorsx.WithStack(ErrInvalidClient.WithHint("The client identifier is not the Entity Identifier of a client.").WithDebugf("The client identifier '%s' is not an Entity Identifier.", id))
	// ASVS v5.0.0-8.2.1: The identity of a client must be certain. The identifiers of this server and of the parties it
	// trusts can not be those of a client.
	case isOpenIDFederationReservedIdentifier(ctx, config, resolver, id):
		return errorsx.WithStack(ErrInvalidClient.WithHint("The client identifier is not the Entity Identifier of a client.").WithDebugf("The client identifier '%s' is the identifier of this authorization server or of a party it trusts.", id))
	// ASVS v5.0.0-1.3.6: A URL which is requested must be validated. A host in an unusual numeric form, which some
	// resolvers read as an IP address, is refused.
	case isOpenIDFederationNumericHost(id):
		return errorsx.WithStack(ErrInvalidClient.WithHint("The client identifier is not the Entity Identifier of a client.").WithDebugf("The host of the client identifier '%s' is not a domain name or an IP address in its usual form.", id))
	default:
		return nil
	}
}

func checkOpenIDFederationClient(client Client, id string) (err error) {
	// ASVS v5.0.0-8.2.1: The identity of a client must be certain. The identifier of the client must be the one
	// requested.
	if reflection.IsNil(client) || client.GetID() != id {
		return errorsx.WithStack(ErrServerError.WithDebugf("The OpenID Federation resolver did not return a client with the identifier '%s'.", id))
	}

	// ASVS v5.0.0-2.2.3: Combined values must be consistent. A client can not be registered in two ways at once.
	if jwt.IsClientIDMetadataDocumentClient(client) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The OpenID Federation resolver returned a client with the identifier '%s' which reports that it was resolved from a Client ID Metadata Document.", id))
	}

	switch jwt.OpenIDFederationRegistrationType(client) {
	case OpenIDFederationRegistrationTypeAutomatic, OpenIDFederationRegistrationTypeExplicit:
		return nil
	default:
		return errorsx.WithStack(ErrServerError.WithDebugf("The OpenID Federation resolver returned a client with the identifier '%s' which does not report the registration type 'automatic' or 'explicit'.", id))
	}
}

func isOpenIDFederationFetchClient(ctx context.Context, config any, client any) (is bool) {
	// ASVS v5.0.0-1.3.6: Outbound requests must be protected against SSRF. The URLs of a client of the federation are
	// fetched with the guarded client.
	if jwt.OpenIDFederationRegistrationType(client) != "" {
		return true
	}

	// A wrapped or stored client may have only its identifier. A caller which has fetchers for Client ID Metadata
	// Documents asks isClientIDMetadataDocumentFetchClient first.
	if jwt.IsClientIDMetadataDocumentClient(client) || !IsOpenIDFederationConfigured(ctx, config) {
		return false
	}

	c, ok := client.(interface{ GetID() string })

	// ASVS v5.0.0-1.3.6: A client which is stored without its registration type is recognized by its identifier, so
	// that the guarded client is used for it as well.
	return ok && !reflection.IsNil(client) && IsOpenIDFederationEntityIdentifier(c.GetID())
}

// IsOpenIDFederationConfigured reports whether the config provides any part of OpenID Federation for clients: a client
// registration type, an OpenIDFederationClientResolver, or a client which fetches the URLs of such clients. A client
// with an Entity Identifier as its identifier may then be one registered through OpenID Federation, also when it is of
// a type which does not implement OpenIDFederationClient.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
func IsOpenIDFederationConfigured(ctx context.Context, config any) (configured bool) {
	provider, ok := config.(OpenIDFederationConfigProvider)
	if !ok {
		return false
	}

	// Any part is enough, as a client registered before the types or the resolver were removed may still be in use.
	return len(provider.GetOpenIDFederationClientRegistrationTypes(ctx)) != 0 ||
		!reflection.IsNil(provider.GetOpenIDFederationClientResolver(ctx)) ||
		provider.GetOpenIDFederationHTTPClient(ctx) != nil ||
		!reflection.IsNil(provider.GetOpenIDFederationJWKSFetcherStrategy(ctx))
}

func openIDFederationHTTPClient(ctx context.Context, config any) (hc *resilient.Client, err error) {
	if provider, ok := config.(OpenIDFederationConfigProvider); ok {
		// The resilient.Client uses one which is not guarded when it has no http.Client.
		if hc = provider.GetOpenIDFederationHTTPClient(ctx); hc != nil && hc.HTTPClient != nil {
			// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
			// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound requests must be protected against SSRF. A client which
			// evidently connects to every address is refused.
			if err = httpguard.Validate(hc); err != nil {
				return nil, errorsx.WithStack(ErrServerError.WithDebugf("The OpenID Federation HTTP client is refused: %s.", err))
			}

			return hc, nil
		}
	}

	// ASVS v5.0.0-16.5.3: Errors must fail closed. There is no fallback to a client which is not guarded.
	return nil, errorsx.WithStack(ErrServerError.WithDebug("The client is registered through OpenID Federation, or its identifier is an Entity Identifier, but no OpenID Federation HTTP client is configured to fetch the URLs of such a client."))
}

func isOpenIDFederationNotFound(err error) (is bool) {
	return IsOutermostError(err, ErrNotFound) && !isOpenIDFederationRefusal(err) &&
		!errors.Is(err, ErrTemporarilyUnavailable) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func isOpenIDFederationUndetermined(err error) (is bool) {
	if !IsOutermostError(err, ErrTemporarilyUnavailable) || isOpenIDFederationRefusal(err) {
		return false
	}

	for e := err; e != nil; e = errors.Unwrap(e) {
		if rfc, ok := e.(*RFC6749Error); ok { //nolint:errorlint
			return IsOutermostError(rfc.Unwrap(), ErrNotFound)
		}

		if _, ok := e.(RFC6749Error); ok { //nolint:errorlint
			return false
		}
	}

	return false
}

func isOpenIDFederationRefusal(err error) (is bool) {
	return errors.Is(err, ErrInvalidTrustChain) || errors.Is(err, ErrInvalidTrustAnchor) || errors.Is(err, ErrInvalidMetadata)
}

func isOpenIDFederationNumericHost(id string) (numeric bool) {
	u, err := url.Parse(id)
	if err != nil {
		return true
	}

	host := openIDFederationHostKey(u)

	if _, err = netip.ParseAddr(host); err == nil {
		return false
	}

	label := host[strings.LastIndexByte(host, '.')+1:]

	if number, ok := strings.CutPrefix(label, "0x"); ok {
		return strings.Trim(number, "0123456789abcdef") == ""
	}

	return strings.Trim(label, "0123456789") == ""
}

func isOpenIDFederationReservedIdentifier(ctx context.Context, config any, resolver OpenIDFederationClientResolver, id string) (reserved bool) {
	identifiers := reservedClientIdentifierURLs(ctx, config)

	if p, ok := config.(EndpointURLsProvider); ok {
		identifiers = append(identifiers, p.GetEndpointURLs(ctx).all()...)
	}

	for _, source := range []any{config, resolver} {
		if p, ok := source.(OpenIDFederationReservedIdentifiersProvider); ok {
			identifiers = append(identifiers, p.GetOpenIDFederationReservedIdentifiers(ctx)...)
		}
	}

	key := openIDFederationIdentifierKey(id)

	for _, identifier := range identifiers {
		// ASVS v5.0.0-1.5.3: URLs must be compared consistently. A reserved identifier is found in any equivalent
		// spelling.
		if identifier != "" && (identifier == id || openIDFederationIdentifierKey(identifier) == key) {
			return true
		}
	}

	return false
}

func openIDFederationIdentifierKey(identifier string) (key string) {
	u, err := url.Parse(identifier)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return identifier
	}

	scheme := strings.ToLower(u.Scheme)
	port := u.Port()

	if number, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(number, 10)
	}

	if (scheme == consts.SchemeHTTPS && port == "443") || (scheme == consts.SchemeHTTP && port == "80") {
		port = ""
	}

	segments := strings.TrimSuffix(path.Clean("/"+u.Path), "/")

	return scheme + "://" + openIDFederationHostKey(u) + ":" + port + segments
}

func openIDFederationHostKey(u *url.URL) (host string) {
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")

	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}

	if address, err := netip.ParseAddr(host); err == nil {
		host = address.Unmap().String()
	}

	return host
}
