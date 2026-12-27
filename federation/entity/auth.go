// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

// ClientAuthenticationConfig is the configuration of the client authentication at the federation endpoints of an
// Entity, of which the method 'private_key_jwt' is implemented. The Entity Configuration and a signed JWK Set are
// never authenticated: a request for one is answered whatever parameters it has.
//
// A request is authenticated when it is an HTTP POST request with the content type
// application/x-www-form-urlencoded, whose body has the parameters of the endpoint, one 'client_assertion_type'
// parameter with the value 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer' and one 'client_assertion'
// parameter. The 'Authorization' header is not read. The checks are made in this order, and a request is refused by
// the first which fails:
//
//  1. A request with a 'client_assertion' or a 'client_assertion_type' parameter in its query component, where '&'
//     and ';' separate parameters, is answered with the status code 400 and the error 'invalid_request', whatever its
//     method and the methods of the endpoint.
//  2. An HTTP GET or HEAD request is not authenticated. It is answered as a request without client authentication
//     where the endpoint accepts 'none', and with the status code 400 and the error 'invalid_client' otherwise.
//  3. An HTTP POST request without either parameter is answered with the status code 400 and the error
//     'invalid_client' where the endpoint does not accept 'none', is answered as a request without client
//     authentication at the Trust Mark status endpoint, whose request is always an HTTP POST request, and is answered
//     with the status code 400 and the error 'invalid_request' at every other endpoint, whose request without client
//     authentication uses the HTTP GET method.
//  4. A request with either parameter at an endpoint which accepts only 'none' is answered with the status code 400
//     and the error 'invalid_request'. Only the Trust Mark status endpoint receives it: every other endpoint which
//     accepts only 'none' answers an HTTP POST request with the status code 405.
//  5. A request with one of the parameters and not the other, or with one of them more than once, is answered with
//     the status code 400 and the error 'invalid_request'.
//  6. The 'client_assertion_type' is the value above, and federation.UnverifiedEndpointClientAssertionIssuer returns
//     the Entity Identifier which the 'client_assertion' claims to be from, of at most MaxClientIdentifierLength
//     bytes. No request is made to another Entity before this.
//  7. Chains resolves a Trust Chain of that Entity to one of its Trust Anchors.
//  8. federation.VerifyEndpointClientAssertion accepts the 'client_assertion' with the Entity Identifier of the
//     Entity as its audience, the Federation Entity Keys of the 'jwks' Claim of the Entity Configuration of the
//     client in that Trust Chain, and the Options of the Config.
//  9. Replay records the issuer and the 'jti' Claim.
//
// A request which fails a check from the sixth is answered with the status code 400, the error 'invalid_client' and
// one description for every one of them, which does not say which check failed and has nothing of the assertion. A
// request with credentials which fail is never answered as a request without client authentication, also where the
// endpoint accepts 'none'. Every 'invalid_client' error has the status code 400 and no 'WWW-Authenticate' header, and
// not the status code 401 which Section 8.9 says it SHOULD have, as the method is not an HTTP authentication scheme.
// The answer to a request which is authenticated has the 'Cache-Control' header 'no-store'.
//
// The Trust Chain of a client is resolved once, and its Federation Entity Keys authenticate the requests which
// waited for that resolution, when it ends, and every request until ClientAuthenticationMaxAge after the time at
// which it started, and never one after its ExpiresAt, by the clock of the Entity. The assertion is verified at the
// time after the resolution: one which expired meanwhile is refused. A Federation Entity Key which a client no
// longer publishes, and a client which a superior no longer issues a Subordinate Statement about, therefore
// authenticates for ClientAuthenticationMaxAge after the last resolution started which found it, or until that
// resolution ended when it took longer, which is ResolverConfig.MaxDuration at most. With a StatementCache of Chains
// the next resolution finds it again: the key for as long as the cache returns the Entity Configuration of the
// client which has it, and the client for as long as the cache returns the Subordinate Statement of its superior
// about it, each until the 'exp' Claim of that statement at most. A key which a client adds is accepted no earlier
// than the key which it replaces is refused.
//
// The keys of at most ClientAuthenticationLimit clients are kept, each for ClientAuthenticationKnownAge after its
// resolution started, and a client is forgotten when a resolution finds no Trust Chain for it, and not when a
// resolution fails for a temporary reason.
//
// The resolution of a Trust Chain makes the Entity send requests to the hosts which the Entity Identifier of the
// assertion names, before anything of the assertion is verified: the Fetcher of Chains MUST refuse a loopback
// address, a private address and every other address which a client is not to reach through the Entity. It is a
// discovery as that of the resolve endpoint, and is counted with them: it is for one client, the requests of that
// client which arrive while it runs wait for it and share its result, it ends after ResolverConfig.MaxDuration, and
// no more than ResolverConfig.MaxDiscoveries run at one time, which are DefaultResolveMaxDuration and
// DefaultMaxDiscoveries for an Entity without a Resolver. A request which needs another is answered at once with the
// status code 503 and the error 'temporarily_unavailable'. A discovery which failed is remembered for the
// ResolveFailureAge as that of the resolve endpoint is: a client whose Trust Chain was not resolved is refused
// meanwhile without another request.
//
// Of the discoveries which run at one time, half, rounded down, are kept when an endpoint accepts 'private_key_jwt',
// and only the others are started for a request to the resolve endpoint which is not authenticated and for the Trust
// Chain of a client which is not known. A discovery which is kept resolves the subject of an authenticated request to
// the resolve endpoint while its client runs no other such discovery and they leave one of the kept discoveries free,
// and is otherwise started as one which is not kept; it resolves again the Trust Chain of a client which is known,
// which those requests do not delay. A client is known when the Entity verified an assertion of the client before, has
// kept its keys, and the assertion of the request is one which federation.VerifyEndpointClientAssertion accepts with
// those keys and which was given no discovery that is kept before, by its issuer and its 'jti' Claim: an assertion
// which is sent again is resolved as that of a client which is not known. At most ClientAuthenticationLimit such
// assertions are remembered, each until it expires, and none is given a discovery that is kept while they are. The keys
// which are kept decide this alone, and authenticate nothing after the ClientAuthenticationMaxAge: an assertion which
// only names such a client, and a client which signs with a key that it added since, are resolved as a client which is
// not known. A request which waits for a discovery that another request started neither starts nor moves it. With
// ResolverConfig.MaxDiscoveries of 1 none is kept.
//
// A client without a Trust Chain which Chains accept, which includes one that publishes no Entity Configuration and
// one whose Trust Chain its metadata policies refuse, is answered with the status code 400 and the error
// 'invalid_client'. A Trust Chain which was not resolved for a temporary reason, as
// federation.ChainResolver.ResolveAll defines it, or within ResolverConfig.MaxDuration, is answered with the status
// code 503 and the error 'temporarily_unavailable', as is a request whose own context ends, by its deadline or as the
// client went away, while it waits for a discovery. Every other error of Chains, a panic of them, and an error of
// Replay which is not an ErrClientAssertionReplayed, is answered with the status code 500 and the error
// 'server_error', and Config.OnError receives its cause: that of a discovery once, and that of Replay for its
// request, which also is a Replay that did not return before the deadline of the request, and is not one whose
// client went away. Only a client whose assertion was verified reaches Replay. Config.OnError receives nothing for
// a request which is refused with another status code. A panic of Replay is not recovered.
//
// Chains fetch the statements of the Entity as those of every other Entity, with requests which are not
// authenticated. When Endpoints.Fetch does not accept 'none', the Subordinate Statements of the Entity are not
// fetched, and a federation.HTTPFetcher reads the refusal as a temporary failure: a client whose Trust Chain has the
// Entity in it is not authenticated, is answered with the status code 503 and the error 'temporarily_unavailable',
// and the failure is remembered for the ResolveFailureAge. The request of the Fetcher is refused by the endpoint
// without a discovery, and holds none of the discoveries. An Entity with Subordinates which authenticate to it either
// accepts 'none' at Endpoints.Fetch or has a Fetcher which answers its own statements from EntityConfiguration and
// SubordinateStatement.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
type ClientAuthenticationConfig struct {
	// Methods are the client authentication methods which each federation endpoint accepts, by the name of the
	// metadata parameter of the endpoint, which is one of the federation.Metadata*Endpoint names of an endpoint that
	// is configured in Endpoints. Each is a list of one or more of federation.EndpointAuthMethodNone and
	// federation.EndpointAuthMethodPrivateKeyJWT, without a value which is repeated. An endpoint without an entry
	// accepts only requests which are not authenticated.
	//
	// Each entry is published as it is in the metadata parameter with the name and the suffix '_auth_methods' of the
	// Entity Type 'federation_entity', and an endpoint without an entry has no such parameter, of which the default
	// is 'none' alone. When a method is 'private_key_jwt', 'endpoint_auth_signing_alg_values_supported' is published
	// with the algorithms which federation.Options.SignatureAlgorithms returns for the Options of the Config, which
	// are those of an assertion that is accepted, and of which at least one is required.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	Methods map[string][]string

	// Chains resolves the Trust Chain of a client, and is required when a method is 'private_key_jwt'. A client is
	// authenticated only with a Trust Chain to one of its Trust Anchors which is valid when it is resolved, its
	// Options validate every Trust Chain, and its limits are those of one resolution.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10
	Chains *federation.ChainResolver

	// Replay records that the client authentication JWT of the issuer with the 'jti' Claim was used, and is required
	// when a method is 'private_key_jwt'. It returns nil when it had no record of the two and has made one, which it
	// keeps until the time of expires, an error which is or wraps ErrClientAssertionReplayed when it has a record of
	// them, and another error when it could not tell. The check and the record are one atomic step over every
	// instance of the Entity: of the calls with one issuer and one 'jti' exactly one returns nil.
	//
	// It is called only after the signature and every Claim of the JWT were verified, so that only the client records
	// a 'jti' of its own. It is safe for concurrent use and returns when its context ends. The Record of a
	// MemoryReplay is one for an Entity with one instance.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// See: https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
	Replay func(ctx context.Context, issuer, jti string, expires time.Time) (err error)
}

type acceptance struct {
	none      bool
	assertion bool
}

type callers struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	recent  *list.List
	earned  map[replayKey]time.Time
}

type caller struct {
	id      string
	keys    *jose.JSONWebKeySet
	from    time.Time
	until   time.Time
	expires time.Time
	proven  bool
}

func (e *Entity) accepts(endpoint string) (accepted acceptance) {
	if accepted, ok := e.methods[endpoint]; ok {
		return accepted
	}

	return acceptance{none: true}
}

func (x *exchange) authenticate(accepted acceptance, posts bool) (ok bool) {
	// ASVS v5.0.0-14.2.1, v5.0.0-15.3.7: Credentials are not sent in the URL, and parameters are not mixed between
	// sources. A request with an assertion in its query is refused.
	if hasCredentials(x.r.URL.RawQuery) {
		x.refuse(federation.ErrInvalidRequest.WithDescription("The parameters '%s' and '%s' are passed in the body of an HTTP POST request, and not in the query component.", parameterClientAssertionType, parameterClientAssertion))

		return false
	}

	if x.r.Method != http.MethodPost {
		// ASVS v5.0.0-10.4.10: A client is authenticated where the endpoint requires it. A GET request has no
		// credentials and is refused there. An endpoint without a configured method accepts every client, as the
		// specification has it.
		if !accepted.none {
			x.refuse(federation.ErrInvalidClient.WithDescription("The endpoint requires client authentication."))
		}

		return accepted.none
	}

	kinds, err := x.parameters(parameterClientAssertionType)
	if err != nil {
		x.refuse(err)

		return false
	}

	assertions, _ := x.parameters(parameterClientAssertion)

	if len(kinds) == 0 && len(assertions) == 0 {
		switch {
		// ASVS v5.0.0-10.4.10: A client is authenticated where the endpoint requires it. A POST request without
		// credentials is refused there.
		case !accepted.none:
			x.refuse(federation.ErrInvalidClient.WithDescription("The endpoint requires client authentication."))
		case !posts:
			x.refuse(federation.ErrInvalidRequest.WithDescription("A request without client authentication uses the HTTP GET method."))
		}

		return accepted.none && posts
	}

	return x.credentials(accepted, kinds, assertions)
}

func (x *exchange) credentials(accepted acceptance, kinds, assertions []string) (ok bool) {
	switch {
	case !accepted.assertion:
		x.refuse(federation.ErrInvalidRequest.WithDescription("The endpoint accepts only requests without client authentication."))
	// ASVS v5.0.0-15.3.7: HTTP parameter pollution is prevented. Each credential parameter is in the request exactly
	// once.
	case len(kinds) != 1 || len(assertions) != 1:
		x.refuse(federation.ErrInvalidRequest.WithDescription("A request with client authentication has the parameters '%s' and '%s', each once.", parameterClientAssertionType, parameterClientAssertion))
	case kinds[0] != clientAssertionTypeJWTBearer:
		x.refuse(notAuthenticated())
	default:
		return x.verify(assertions[0])
	}

	return false
}

func (x *exchange) verify(assertion string) (ok bool) {
	e, ctx := x.entity, x.r.Context()

	claimed, err := federation.UnverifiedEndpointClientAssertionIssuer(assertion)
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A malformed assertion or a
	// long identifier is refused before a Trust Chain is resolved.
	if err != nil || len(claimed) > MaxClientIdentifierLength {
		x.refuse(notAuthenticated())

		return false
	}

	resolved, refused := e.keysOf(ctx, assertion, claimed)

	switch {
	case refused != nil:
		x.reject(refused)

		return false
	case resolved == nil:
		x.reject(unidentified())

		return false
	}

	now := e.now(ctx)

	// A Trust Chain is valid only until its expiration time.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.4
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. The keys of a Trust Chain which has
	// expired authenticate nobody.
	if !now.Before(resolved.expires) {
		x.reject(unidentified())

		return false
	}

	// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: A confidential client is authenticated with public-key cryptography. The
	// assertion is verified for this Entity with the keys of the validated Trust Chain of the client.
	issuer, jti, expires, err := federation.VerifyEndpointClientAssertion(assertion, e.config.EntityID, resolved.keys, e.at(now))

	switch {
	case errors.Is(err, federation.ErrServerError):
		x.refuse(fault("the client authentication JWT of %q could not be verified: %w", claimed, err))

		return false
	// ASVS v5.0.0-9.1.3: Tokens are verified with key material of their issuer. The issuer which was verified is the
	// one whose keys were used.
	case err != nil, issuer != claimed:
		x.refuse(notAuthenticated())

		return false
	}

	e.callers.prove(*resolved, now)

	// ASVS v5.0.0-10.4.16: Client authentication is resistant to replay. An assertion authenticates only when its 'jti'
	// was not recorded before, and every error of the record refuses the request.
	switch err = e.config.ClientAuthentication.Replay(ctx, claimed, jti, expires); {
	case err == nil:
		x.caller = claimed

		return true
	case errors.Is(err, ErrClientAssertionReplayed):
		x.refuse(notAuthenticated())
	case ctx.Err() != nil:
		x.refuse(ended(ctx))
	default:
		x.refuse(fault("the Replay of the ClientAuthentication could not record the client authentication JWT of %q: %w", claimed, err))
	}

	return false
}

func hasCredentials(query string) (has bool) {
	for pair := range strings.FieldsFuncSeq(query, func(r rune) bool { return r == '&' || r == ';' }) {
		name, _, _ := strings.Cut(pair, "=")

		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}

		if name == parameterClientAssertion || name == parameterClientAssertionType {
			return true
		}
	}

	return false
}

func notAuthenticated() (refused *federation.Error) {
	// ASVS v5.0.0-16.5.1: A generic message is returned for a security-sensitive error. Every check which fails has
	// this one answer, which does not say which it was.
	return federation.ErrInvalidClient.WithDescription("The client authentication of the request failed.")
}

func (e *Entity) keysOf(ctx context.Context, assertion, id string) (resolved *caller, refused *federation.Error) {
	now := e.now(ctx)

	kept, ok := e.callers.get(id, now)

	switch {
	// ASVS v5.0.0-9.1.3: Tokens are verified with current key material of a trusted source. Keys authenticate for a
	// minute after their resolution started, and then the Trust Chain is resolved again.
	case ok && kept.usable(now):
		return &kept, nil
	case ok && kept.proven:
		issuer, jti, expires, err := federation.VerifyEndpointClientAssertion(assertion, e.config.EntityID, kept.keys, e.at(now))

		ok = err == nil && issuer == id && e.callers.earn(replayKey{issuer, jti}, expires, now)
	default:
		ok = false
	}

	found, refused := e.discover(ctx, resolveKey{subject: id}, ok, "")

	return found.caller, refused
}

func (e *Entity) identify(ctx context.Context, id string) (resolved *caller, err error) {
	defer func() {
		// ASVS v5.0.0-16.5.4: A last resort handler catches an unhandled exception. A panic of the resolver refuses the
		// request and does not end the process.
		if cause := recover(); cause != nil {
			resolved, err = nil, fault("the Chains of the ClientAuthentication panicked: %v", cause)
		}
	}()

	started := e.now(ctx)

	chain, err := e.config.ClientAuthentication.Chains.Resolve(ctx, id, federation.WithClock(e.provided(ctx)))
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-16.5.3: Validation fails closed. A Trust Chain which is not the one of this client is an error.
	if chain == nil || len(chain.Statements) == 0 || chain.Subject != id || !chain.Statements[0].IsEntityConfiguration() || chain.Statements[0].Issuer != id {
		return nil, fault("the Chains of the ClientAuthentication returned a Trust Chain which is not that of %q", id)
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. The keys of the client are not used
	// after its Trust Chain expired.
	resolved = &caller{id: id, keys: chain.Statements[0].JWKS, from: started, until: earliest(started.Add(ClientAuthenticationMaxAge), chain.ExpiresAt), expires: chain.ExpiresAt}

	if resolved.keys == nil || len(resolved.keys.Keys) == 0 || !resolved.until.After(started) {
		return nil, &resolveError{notAuthenticated()}
	}

	e.callers.set(*resolved, e.now(ctx))

	return resolved, nil
}

func callerRefusal(id string, err error) (refused *federation.Error, reported error) {
	if own, ok := errors.AsType[*resolveError](err); ok {
		return own.refused, nil
	}

	switch codeOf(err) {
	case federation.ErrNotFound.Code, federation.ErrInvalidTrustChain.Code, federation.ErrInvalidMetadata.Code, federation.ErrInvalidRequest.Code:
		return notAuthenticated(), nil
	case federation.ErrTemporarilyUnavailable.Code:
		return unidentified(), nil
	default:
		return federation.ErrServerError, fault("the Trust Chain of the client %q was not resolved: %w", id, err)
	}
}

func unidentified() (refused *federation.Error) {
	return federation.ErrTemporarilyUnavailable.WithDescription("The client could not be authenticated at this time.")
}

func (k *caller) usable(now time.Time) (usable bool) {
	return !now.Before(k.from) && now.Before(k.until)
}

func (c *callers) get(id string, now time.Time) (kept caller, ok bool) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The known clients are only touched
	// while this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[id]
	if !ok {
		return caller{}, false
	}

	if kept = *element.Value.(*caller); kept.forgotten(now) {
		c.remove(element)

		return caller{}, false
	}

	c.recent.MoveToBack(element)

	return kept, true
}

func (k *caller) forgotten(now time.Time) (forgotten bool) {
	return now.Before(k.from) || !now.Before(k.from.Add(ClientAuthenticationKnownAge))
}

func (c *callers) set(resolved caller, now time.Time) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The known clients are only touched
	// while this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	if element, ok := c.entries[resolved.id]; ok {
		resolved.proven = element.Value.(*caller).proven

		c.remove(element)
	}

	c.add(&resolved, now)
}

func (c *callers) prove(verified caller, now time.Time) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The known clients are only touched
	// while this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	if element, ok := c.entries[verified.id]; ok {
		element.Value.(*caller).proven = true

		return
	}

	verified.proven = true

	c.add(&verified, now)
}

func (c *callers) earn(assertion replayKey, expires, now time.Time) (earned bool) {
	// ASVS v5.0.0-15.4.1, v5.0.0-15.4.2: Shared objects are accessed safely, and a check and its action are one atomic
	// operation. Of several requests with one assertion a single one earns a discovery which is kept.
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.earned[assertion]; ok {
		return false
	}

	if len(c.earned) >= ClientAuthenticationLimit {
		for kept, until := range c.earned {
			if now.After(until) {
				delete(c.earned, kept)
			}
		}
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The assertions which are
	// remembered are bounded, and none more is given a discovery which is kept.
	if len(c.earned) >= ClientAuthenticationLimit {
		return false
	}

	if c.earned == nil {
		c.earned = map[replayKey]time.Time{}
	}

	c.earned[assertion] = expires

	return true
}

func (c *callers) forget(id string) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The known clients are only touched
	// while this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	if element, ok := c.entries[id]; ok {
		c.remove(element)
	}
}

func (c *callers) add(added *caller, now time.Time) {
	if c.entries == nil {
		c.entries, c.recent = map[string]*list.Element{}, list.New()
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The clients which are kept
	// are bounded, and those which never authenticated are evicted first.
	if len(c.entries) >= ClientAuthenticationLimit {
		c.evict(added.proven, now)
	}

	if len(c.entries) < ClientAuthenticationLimit {
		c.entries[added.id] = c.recent.PushBack(added)
	}
}

func (c *callers) evict(proven bool, now time.Time) {
	var unproven *list.Element

	for element := c.recent.Front(); element != nil; {
		next, kept := element.Next(), element.Value.(*caller)

		switch {
		case kept.forgotten(now):
			c.remove(element)
		case unproven == nil && !kept.proven:
			unproven = element
		}

		element = next
	}

	switch {
	case len(c.entries) < ClientAuthenticationLimit:
	case unproven != nil:
		c.remove(unproven)
	case proven:
		c.remove(c.recent.Front())
	}
}

func (c *callers) remove(element *list.Element) {
	delete(c.entries, c.recent.Remove(element).(*caller).id)
}

func (c *Config) authentication() (err error) {
	auth := c.ClientAuthentication
	if auth == nil {
		return nil
	}

	var assertion bool

	endpoints := c.Endpoints.all()

	for _, name := range slices.Sorted(maps.Keys(auth.Methods)) {
		methods := auth.Methods[name]

		i := slices.IndexFunc(endpoints, func(e endpoint) bool { return e.parameter == name })

		switch {
		case i < 0:
			return fmt.Errorf("entity: the Methods of the ClientAuthentication have the name '%s', which is not the metadata parameter of a federation endpoint", name)
		case endpoints[i].location == "":
			return fmt.Errorf("entity: the Methods of the ClientAuthentication have the name '%s' and Endpoints.%s is not configured", name, endpoints[i].field)
		case len(methods) == 0:
			return fmt.Errorf("entity: '%s' has no method in the Methods of the ClientAuthentication", name)
		}

		for j, method := range methods {
			switch {
			case method != federation.EndpointAuthMethodNone && method != federation.EndpointAuthMethodPrivateKeyJWT:
				return fmt.Errorf("entity: the Methods of the ClientAuthentication have the method '%s' for '%s', which is not '%s' or '%s'", method, name, federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT)
			case slices.Contains(methods[:j], method):
				return fmt.Errorf("entity: the Methods of the ClientAuthentication have the method '%s' for '%s' more than once", method, name)
			}

			assertion = assertion || method == federation.EndpointAuthMethodPrivateKeyJWT
		}
	}

	switch {
	case !assertion:
		return nil
	case len(auth.Chains.TrustAnchors()) == 0:
		return fmt.Errorf("entity: the Chains of the ClientAuthentication are nil or were not made by federation.NewChainResolver, and a method is '%s'", federation.EndpointAuthMethodPrivateKeyJWT)
	// ASVS v5.0.0-10.4.16: Client authentication is resistant to replay. An Entity which accepts private_key_jwt
	// without a record of used assertions is refused when it is made.
	case auth.Replay == nil:
		return fmt.Errorf("entity: the Replay of the ClientAuthentication is nil, and a method is '%s'", federation.EndpointAuthMethodPrivateKeyJWT)
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. An Entity whose allowlist has no supported
	// algorithm is refused when it is made.
	case len(c.Options.SignatureAlgorithms()) == 0:
		return fmt.Errorf("entity: the Options accept no algorithm of a signature, and a method is '%s'", federation.EndpointAuthMethodPrivateKeyJWT)
	}

	return nil
}

func (a *ClientAuthenticationConfig) clone() (cloned *ClientAuthenticationConfig) {
	if a == nil {
		return nil
	}

	cloned = &ClientAuthenticationConfig{Chains: a.Chains, Replay: a.Replay}

	if a.Methods != nil {
		cloned.Methods = make(map[string][]string, len(a.Methods))

		for name, methods := range a.Methods {
			cloned.Methods[name] = slices.Clone(methods)
		}
	}

	return cloned
}

func (a *ClientAuthenticationConfig) acceptances() (accepted map[string]acceptance, assertion bool) {
	if a == nil {
		return nil, false
	}

	accepted = make(map[string]acceptance, len(a.Methods))

	for name, methods := range a.Methods {
		endpoint := acceptance{none: slices.Contains(methods, federation.EndpointAuthMethodNone), assertion: slices.Contains(methods, federation.EndpointAuthMethodPrivateKeyJWT)}

		accepted[name], assertion = endpoint, assertion || endpoint.assertion
	}

	return accepted, assertion
}

func (e *Entity) publish(parameters map[string]any) {
	auth := e.config.ClientAuthentication
	if auth == nil {
		return
	}

	for name, methods := range auth.Methods {
		parameters[name+federation.MetadataAuthMethodsSuffix] = anyStrings(methods)
	}

	if e.assertion {
		parameters[federation.MetadataEndpointAuthSigningAlgValuesSupported] = anyStrings(e.config.Options.SignatureAlgorithms())
	}
}

func anyStrings[S ~string](values []S) (elements []any) {
	elements = make([]any, len(values))

	for i, value := range values {
		elements[i] = string(value)
	}

	return elements
}
