// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// EndpointAuthStrategyConfig is the configuration DefaultEndpointAuthStrategy depends on. It names the DPoP, mTLS
// and sender-constraint providers required by oauth2.BearerAuthorizationConfig, as the client registration endpoint
// checks the proof-of-possession binding of the creation token it is presented with. It names no scope or audience
// strategy provider, as the required audience and scope are matched by exact containment.
type EndpointAuthStrategyConfig interface {
	oauth2.RFC7591ClientRegistrationConfigProvider
	oauth2.RFC7591ClientRegistrationPolicyProvider
	oauth2.IssuerProvider
	oauth2.JWKSFetcherStrategyProvider
	oauth2.HTTPClientProvider
	oauth2.DPoPConfigProvider
	oauth2.MTLSConfigProvider
	oauth2.EnforceSenderConstrainedAccessTokensProvider
	oauth2.GrantAssertionAlgorithmsProvider
}

// DefaultEndpointAuthStrategy is the oauth2.ClientRegistrationEndpointAuthStrategy used to authenticate requests to
// the client registration (RFC 7591) and client configuration (RFC 7592) endpoints.
//
// The two endpoints take two different credentials, from two different storage namespaces:
//
//   - The client registration endpoint takes an ordinary access token, obtained through the token endpoint like any
//     other and resolved from access token storage, or a JWT access token validated per RFC 9068 Section 4. A JWT from
//     this server is also resolved from storage unless GetRFC7591ClientRegistrationStatelessAccessTokens is set, and a
//     JWT from a trusted issuer never is. It is authorized by its granted audience containing this endpoint's audience exactly and its granted
//     scopes containing the configured registration scope exactly.
//   - The client configuration endpoint takes a client management token, which lives in its own storage namespace,
//     never expires, and is audienced at exactly one client's registration_client_uri.
//
// Each branch consults exactly one of the two namespaces, which is what keeps a token of one kind from being
// presented at the other's endpoint.
type DefaultEndpointAuthStrategy struct {
	Config              EndpointAuthStrategyConfig
	Store               Storage
	Strategy            ClientRegistrationTokenStrategy
	AccessTokenStrategy hoauth2.AccessTokenStrategy

	// JWTStrategy decodes and verifies a JWT client creation token. When nil, AccessTokenStrategy is used if it
	// implements jwt.Strategy, and otherwise every creation token is resolved from access token storage.
	JWTStrategy jwt.Strategy

	discovery     jwksURIDiscovery
	jwksRefreshes jwksRefreshLimiter
}

// NewDefaultEndpointAuthStrategy returns a new *DefaultEndpointAuthStrategy.
func NewDefaultEndpointAuthStrategy(config EndpointAuthStrategyConfig, store Storage, strategy ClientRegistrationTokenStrategy, access hoauth2.AccessTokenStrategy) (auth *DefaultEndpointAuthStrategy) {
	return &DefaultEndpointAuthStrategy{
		Config:              config,
		Store:               store,
		Strategy:            strategy,
		AccessTokenStrategy: access,
	}
}

// AuthenticateClientRegistrationRequest implements oauth2.ClientRegistrationEndpointAuthStrategy. id is empty for a
// client registration request (RFC 7591) and carries the target client id for a client configuration request (RFC
// 7592).
//
// Exactly one Authorization header must be present, with a non-empty remainder. The client registration endpoint
// accepts Bearer (RFC 6750) and DPoP (RFC 9449 Section 7.1); the client configuration endpoint accepts Bearer only,
// because a management token can never be bound.
//
// The client registration branch reports:
//
//   - oauth2.ErrInvalidRequest (400) when more than one Authorization header is present, per RFC 9449
//     Section 7.2 Figure 19.
//   - oauth2.ErrInsufficientScope (403) when the credential holds none of the required scopes, per RFC 6750
//     Section 3.1.
//   - oauth2.ErrInvalidDPoPProof or oauth2.ErrUseDPoPNonce for a failure of the RFC 9449 Section 4.3 criteria.
//   - oauth2.ErrInvalidToken (401) for everything else, per RFC 6750 Section 3.1, so an unknown, expired, or
//     wrongly audienced token cannot be told apart. Storage and token validation errors are never surfaced in the
//     client-facing hint.
//   - The failure itself, such as oauth2.ErrServerError (500) or oauth2.ErrTemporarilyUnavailable (503), when the token
//     store or the keys of a trusted issuer fail, as oauth2.IntrospectionServerFailure classifies it, since such a
//     failure says nothing about the token.
//
// The client configuration branch reports oauth2.ErrRequestUnauthorized (401) for every failure to resolve or authorize
// the token itself, and the same codes as above for a malformed Authorization header: oauth2.ErrInvalidRequest (400)
// when more than one is present, and oauth2.ErrInvalidToken (401) when none is present or the scheme is not Bearer. A
// failure of the token store is reported as the failure itself, as for the client registration branch. See RFC 7592
// Section 2.
func (s *DefaultEndpointAuthStrategy) AuthenticateClientRegistrationRequest(ctx context.Context, r *http.Request, id string) (requester oauth2.Requester, err error) {
	var tokenString string

	if len(id) == 0 {
		if tokenString, err = endpointToken(r, true); err != nil {
			return nil, err
		}

		return s.authenticateClientRegistration(ctx, r, tokenString)
	}

	if tokenString, err = endpointToken(r, false); err != nil {
		return nil, err
	}

	return s.authenticateClientConfiguration(ctx, r, tokenString, id)
}

// authenticateClientRegistration authenticates a client registration request (RFC 7591). The credential is an ordinary
// access token, resolved from access token storage and authorized by oauth2.ValidateBearerAuthorization.
//
// Any binding is read off the hydrated accessTokenSession, so a store that keeps sessions serialized and uses its own
// session type only surfaces a thumbprint if that type's JSON keys match those of oauth2.DefaultSession or
// handler/oauth2.JWTSession. Otherwise the token looks unbound: nothing is enforced, or with GetDPoPEnforce or
// GetMTLSEnforce set every registration request is rejected.
//
// The registration policy claim is read from the same session's extra claims, so the same caveat applies: a session
// type which does not round-trip its extra claims, or does not implement oauth2.ExtraClaimsSession, yields a token
// that carries no policy.
//
// The result is a RegistrationPolicyRequester whose counter key is "session:" followed by the request id, or empty when
// the stored requester has no id so that a 'max_registrations' policy fails rather than sharing one counter.
//
// When a JWT strategy is available, a token with the shape of a JWS is instead validated by
// authenticateClientRegistrationJWT, and a token with the shape of a JWE is rejected.
func (s *DefaultEndpointAuthStrategy) authenticateClientRegistration(ctx context.Context, r *http.Request, tokenString string) (requester oauth2.Requester, err error) {
	if strategy := s.jwtStrategy(); strategy != nil {
		switch strings.Count(tokenString, ".") {
		case 2:
			return s.authenticateClientRegistrationJWT(ctx, r, strategy, tokenString)
		case 4:
			return nil, errInvalidAccessToken(errors.New("encrypted access tokens are not supported at the client registration endpoint"))
		}
	}

	signature := s.AccessTokenStrategy.AccessTokenSignature(ctx, tokenString)

	if signature == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The provided credential does not appear to be an Access Token."))
	}

	// A concrete session is passed, never nil: the store hydrates it and ValidateAccessToken reads the expiry back off
	// it.
	if requester, err = s.Store.GetAccessTokenSession(ctx, signature, &accessTokenSession{}); err != nil {
		return nil, tokenLookupError(err, errInvalidAccessToken)
	}

	if err = s.AccessTokenStrategy.ValidateAccessToken(ctx, requester, tokenString); err != nil {
		return nil, tokenLookupError(err, errInvalidAccessToken)
	}

	// A client resolved from a Client ID Metadata Document is not registered and never registers clients.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-9.1
	// ASVS v5.0.0-8.2.1: Functions are restricted to those with permission. A Client ID Metadata Document client can
	// not register clients.
	if jwt.IsClientIDMetadataDocumentClient(requester.GetClient()) {
		return nil, errDocumentClientAccessToken()
	}

	var client oauth2.Client

	// ASVS v5.0.0-10.3.1, v5.0.0-10.3.2, v5.0.0-10.3.5: The access token must be intended for this endpoint, have the
	// scope for registration, and be presented with a proof of the key it is bound to.
	if client, err = oauth2.ValidateBearerAuthorization(ctx, s.Config, s.Store, r, requester, tokenString, oauth2.BearerAuthorization{
		Audiences: s.Config.GetRFC7591ClientRegistrationEndpointAudiences(ctx),
		Endpoints: s.registrationEndpoints(ctx),
		Scopes:    s.Config.GetRFC7591ClientRegistrationScopes(ctx),
	}); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-8.2.1: Functions are restricted to those with permission. A Client ID Metadata Document client can
	// not register clients.
	if jwt.IsClientIDMetadataDocumentClient(client) {
		return nil, errDocumentClientAccessToken()
	}

	var key string

	if id := requester.GetID(); id != "" {
		key = "session:" + id
	}

	return newPolicyRequester(newDetachedRequester(requester, requester.GetID()), s.Config.GetRFC7591ClientRegistrationPolicyClaim(ctx), key, true), nil
}

// authenticateClientRegistrationJWT authenticates a client registration request (RFC 7591) presenting a JWT access
// token, validated per RFC 9068 Section 4: the 'typ' header is 'at+jwt', the signature
// verifies with the keys of strategy, 'iss' equals GetIssuer exactly, 'exp' is present and in the future,
// and 'jti' is present. The proof-of-possession binding, scope and audience are then checked by
// oauth2.ValidateBearerAuthorization against the requester rebuilt from the claims, as for an opaque token.
//
// A token whose unverified 'iss' equals an entry of GetRFC7591ClientRegistrationTrustedIssuers exactly is instead
// verified with the keys published at that entry's JSONWebKeysURI, or at the 'jwks_uri' of the issuer's OpenID
// Connect Discovery 1.0 metadata when it has none, and must then carry that 'iss' exactly. The
// unverified 'iss' only selects the keys: a token claiming GetIssuer is verified with this server's keys
// alone, and any other 'iss' is rejected. The key is the one named by the 'kid' header, the set being refreshed when it
// holds no such key at most once a minute per location; a token without a 'kid' is verified only when exactly one key
// of the set matches its 'alg'.
// Only asymmetric algorithms are accepted from a trusted issuer.
//
// A token issued by this server must also resolve from access token storage, so that revoking it takes effect, unless
// GetRFC7591ClientRegistrationStatelessAccessTokens is set and its policy does not set 'max_registrations'.
//
// The result is a RegistrationPolicyRequester carrying the registration policy claim of the token. Its counter key is
// "session:" followed by the request id when the token was resolved from storage, as that id survives a refresh, and
// otherwise "jwt:" followed by the JSON array of the 'iss' and 'jti' claims. Its policy may hold 'pattern' rules when the token
// was issued by this server or by an issuer of GetRFC7591ClientRegistrationPatternIssuers.
//
// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
//
//nolint:gocyclo
func (s *DefaultEndpointAuthStrategy) authenticateClientRegistrationJWT(ctx context.Context, r *http.Request, strategy jwt.Strategy, tokenString string) (requester oauth2.Requester, err error) {
	var (
		issuer string
		opts   []jwt.StrategyOpt
	)

	// ASVS v5.0.0-9.1.3: Keys are from trusted sources. The unverified issuer only selects between issuers which are
	// already trusted.
	if issuer, opts, err = s.clientRegistrationJWTIssuer(ctx, tokenString); err != nil {
		if failure, ok := isKeySourceFailure(err); ok {
			return nil, errKeySourceFailure(failure, "The keys of the access token issuer could not be retrieved.")
		}

		return nil, errInvalidAccessToken(err)
	}

	var token *jwt.Token

	// ASVS v5.0.0-9.1.1: The signature is verified before the contents of the token are accepted.
	if token, err = strategy.Decode(ctx, tokenString, opts...); err != nil {
		if failure, ok := oauth2.IssuerKeySourceFailure(err); ok {
			return nil, errorsx.WithStack(failure)
		}

		if failure, ok := isKeySourceFailure(err); ok {
			return nil, errKeySourceFailure(failure, "The keys of the access token issuer could not be retrieved.")
		}

		return nil, errInvalidAccessToken(err)
	}

	// ASVS v5.0.0-9.2.2: A token must be the correct type. Only one with the 'typ' header of an access token is
	// accepted.
	if err = token.Valid(jwt.ValidateTypes(jwt.JSONWebTokenTypeAccessToken)); err != nil {
		return nil, errInvalidAccessToken(err)
	}

	// ASVS v5.0.0-9.2.1: A token is only accepted within its validity time span. The 'exp' claim is required.
	if err = token.Claims.Valid(jwt.ValidateTimeFunc(oauth2.GetClock(ctx, s.Config).NowUTC), jwt.ValidateIssuer(issuer), jwt.ValidateRequireExpiresAt()); err != nil {
		return nil, errInvalidAccessToken(err)
	}

	claims := token.Claims.ToMapClaims()

	jti, _ := claims[consts.ClaimJWTID].(string)

	if jti == "" {
		return nil, errInvalidAccessToken(errors.New("the token does not have a 'jti' claim"))
	}

	claim, hasClaim := claims[s.Config.GetRFC7591ClientRegistrationPolicyClaim(ctx)]

	var (
		key      string
		resolved bool
	)

	// ASVS v5.0.0-7.4.1, v5.0.0-8.3.2: A revoked token can not be used. A JWT this server issued is also resolved from
	// storage, unless RFC7591ClientRegistrationStatelessAccessTokens is set, which is not the default.
	if issuer == s.Config.GetIssuer(ctx) && (!s.Config.GetRFC7591ClientRegistrationStatelessAccessTokens(ctx) || policyClaimLimitsRegistrations(claim)) {
		if key, err = s.storedCounterKey(ctx, tokenString); err != nil {
			return nil, tokenLookupError(err, errInvalidAccessToken)
		}

		resolved = true
	}

	requester = hoauth2.AccessTokenJWTToRequest(token)

	// A token of a trusted issuer was issued to a client of that issuer, which has no registration here.
	var store oauth2.ClientGetter

	if issuer == s.Config.GetIssuer(ctx) {
		store = s.Store
	}

	var client oauth2.Client

	// ASVS v5.0.0-10.3.1, v5.0.0-10.3.2, v5.0.0-10.3.5: The access token must be intended for this endpoint, have the
	// scope for registration, and be presented with a proof of the key it is bound to.
	if client, err = oauth2.ValidateBearerAuthorization(ctx, s.Config, store, r, requester, tokenString, oauth2.BearerAuthorization{
		Audiences: s.Config.GetRFC7591ClientRegistrationEndpointAudiences(ctx),
		Endpoints: s.registrationEndpoints(ctx),
		Scopes:    s.Config.GetRFC7591ClientRegistrationScopes(ctx),
	}); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-8.2.1: Functions are restricted to those with permission. A Client ID Metadata Document client can
	// not register clients.
	if jwt.IsClientIDMetadataDocumentClient(client) {
		return nil, errDocumentClientAccessToken()
	}

	if !resolved {
		var identity []byte

		if identity, err = json.Marshal([]string{issuer, jti}); err != nil {
			return nil, errInvalidAccessToken(err)
		}

		key = "jwt:" + string(identity)
	}

	patterns := issuer == s.Config.GetIssuer(ctx) || slices.Contains(s.Config.GetRFC7591ClientRegistrationPatternIssuers(ctx), issuer)

	return &policyRequester{Requester: requester, claim: claim, ok: hasClaim, key: key, patterns: patterns}, nil
}

func errDocumentClientAccessToken() error {
	return errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The provided Access Token is not valid.").WithDebug("The Access Token was issued to a client resolved from a Client ID Metadata Document."))
}

func (s *DefaultEndpointAuthStrategy) storedCounterKey(ctx context.Context, tokenString string) (key string, err error) {
	signature := s.AccessTokenStrategy.AccessTokenSignature(ctx, tokenString)

	if signature == "" {
		signature = tokenString[strings.LastIndexByte(tokenString, '.')+1:]
	}

	var stored oauth2.Requester

	if stored, err = s.Store.GetAccessTokenSession(ctx, signature, &accessTokenSession{}); err != nil {
		return "", err
	}

	if id := stored.GetID(); id != "" {
		key = "session:" + id
	}

	return key, nil
}

func policyClaimLimitsRegistrations(claim any) bool {
	policy, ok := claim.(map[string]any)
	if !ok {
		return false
	}

	_, ok = policy[policyMemberMaxRegistrations]

	return ok
}

func (s *DefaultEndpointAuthStrategy) clientRegistrationJWTIssuer(ctx context.Context, tokenString string) (issuer string, opts []jwt.StrategyOpt, err error) {
	var parsed *josejwt.JSONWebToken

	if parsed, err = josejwt.ParseSigned(tokenString, slices.Concat(jwt.SignatureAlgorithms, jwt.MLDSASignatureAlgorithms)); err != nil {
		return "", nil, err
	}

	var claims struct {
		Issuer string `json:"iss"`
	}

	if err = parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return "", nil, err
	}

	if claims.Issuer == "" {
		return "", nil, errors.New("the token does not have an 'iss' claim")
	}

	if self := s.Config.GetIssuer(ctx); self != "" && claims.Issuer == self {
		return self, nil, nil
	}

	for _, trusted := range s.Config.GetRFC7591ClientRegistrationTrustedIssuers(ctx) {
		// ASVS v5.0.0-9.1.3: Keys are from trusted sources. An issuer which is not configured as trusted is refused.
		if trusted.Issuer == "" || trusted.Issuer != claims.Issuer {
			continue
		}

		var location string

		if location, err = s.discovery.resolve(ctx, s.Config, trusted); err != nil {
			return "", nil, &keySourceError{err: err}
		}

		return trusted.Issuer, []jwt.StrategyOpt{
			jwt.WithSigAlgorithm(trustedIssuerSigningAlgs(ctx, s.Config)...),
			jwt.WithKeyFunc(jwksKeyFunc(s.Config, &s.jwksRefreshes, location)),
		}, nil
	}

	return "", nil, fmt.Errorf("the issuer '%s' is neither this server nor a trusted issuer", claims.Issuer)
}

func trustedIssuerSigningAlgs(ctx context.Context, config oauth2.GrantAssertionAlgorithmsProvider) []jose.SignatureAlgorithm {
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. Symmetric algorithms and 'none' are removed,
	// which prevents key confusion.
	return jwt.ToAsymmetricSignatureAlgorithms(oauth2.FilterSecurityProfileSigningAlgValues(ctx, config, nil, config.GetRFC7591TrustedIssuerSigningAlgValues(ctx)))
}

func jwksKeyFunc(config oauth2.JWKSFetcherStrategyProvider, limiter *jwksRefreshLimiter, location string) jwt.KeyFuncJWS {
	return func(ctx context.Context, token *josejwt.JSONWebToken, _ jwt.MapClaims) (key *jose.JSONWebKey, err error) {
		if len(token.Headers) != 1 {
			return nil, errors.New("the token does not have exactly one signature")
		}

		kid, alg := token.Headers[0].KeyID, token.Headers[0].Algorithm
		fetcher := config.GetJWKSFetcherStrategy(ctx)

		var jwks *jose.JSONWebKeySet

		if jwks, err = fetcher.Resolve(ctx, location, false); err != nil {
			return nil, &keySourceError{err: err}
		}

		if key, err = jwt.SearchJWKS(jwks, kid, alg, jwt.JSONWebTokenUseSignature, true); err == nil {
			return key, nil
		}

		// The 'kid' of an unverified token is attacker controlled, so the forced refresh it triggers is rate limited.
		// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: Costly functions are protected from excessive calls. The refresh of a key
		// set which an unknown 'kid' causes is rate limited.
		if !limiter.allow(location, oauth2.GetClock(ctx, config).NowUTC()) {
			return nil, err
		}

		if jwks, err = fetcher.Resolve(ctx, location, true); err != nil {
			return nil, &keySourceError{err: err}
		}

		return jwt.SearchJWKS(jwks, kid, alg, jwt.JSONWebTokenUseSignature, true)
	}
}

// jwksRefreshLimiter permits at most one forced refresh of each key set location per jwksRefreshInterval.
type jwksRefreshLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *jwksRefreshLimiter) allow(location string, now time.Time) bool {
	// ASVS v5.0.0-15.4.1: Objects shared between goroutines are accessed safely. The refresh times are guarded by a
	// mutex.
	l.mu.Lock()
	defer l.mu.Unlock()

	if last, ok := l.last[location]; ok && now.Sub(last) < jwksRefreshInterval {
		return false
	}

	if l.last == nil {
		l.last = map[string]time.Time{}
	}

	l.last[location] = now

	return true
}

func (s *DefaultEndpointAuthStrategy) jwtStrategy() (strategy jwt.Strategy) {
	if s.JWTStrategy != nil {
		return s.JWTStrategy
	}

	if strategy, ok := s.AccessTokenStrategy.(jwt.Strategy); ok {
		return strategy
	}

	return nil
}

func errInvalidAccessToken(err error) error {
	// ASVS v5.0.0-16.5.1: A generic message is returned for a security-sensitive error. The cause is only in the debug
	// field.
	return errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The provided Access Token is not valid.").WithWrap(err).WithDebugError(err))
}

func errInvalidClientRegistrationToken(err error) error {
	return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithHint("The provided Client Registration Token is not valid.").WithWrap(err).WithDebugError(err))
}

func tokenLookupError(err error, rejection func(err error) error) error {
	if hoauth2.IsTokenRejection(err) {
		return rejection(err)
	}

	return errorsx.WithStack(oauth2.ServerFailureError(err))
}

type keySourceError struct {
	err error
}

func (e *keySourceError) Error() string {
	return e.err.Error()
}

func (e *keySourceError) Unwrap() error {
	return e.err
}

func isKeySourceFailure(err error) (failure error, ok bool) {
	source, ok := errors.AsType[*keySourceError](err)

	if !ok {
		var verr *jwt.ValidationError

		if verr, ok = errors.AsType[*jwt.ValidationError](err); !ok || verr.Inner == nil {
			return nil, false
		}

		if source, ok = errors.AsType[*keySourceError](verr.Inner); !ok {
			return nil, false
		}
	}

	if failure, ok = oauth2.IntrospectionServerFailure(source.err); ok {
		return failure, true
	}

	return oauth2.ErrServerError.WithWrap(source.err).WithDebugError(source.err), true
}

func errKeySourceFailure(failure error, hint string) error {
	rfc := oauth2.ErrorToRFC6749Error(failure)

	return errorsx.WithStack((&oauth2.RFC6749Error{ErrorField: rfc.ErrorField, DescriptionField: rfc.DescriptionField, CodeField: rfc.CodeField}).WithHint(hint).WithWrap(failure).WithDebugError(failure))
}

// authenticateClientConfiguration authenticates a client configuration request (RFC 7592) for the client named by id.
// The credential is a client management token, resolved from the client registration token namespace.
//
// The checks run in a fixed order, each a precondition of the next:
//
//  1. The token yields a non-empty client registration token signature.
//  2. That signature resolves to a stored client registration token session.
//  3. The token itself validates against that session (signature and expiry).
//  4. Its granted audience contains this client's registration_client_uri exactly.
//  5. The client the token was issued to is the client named by id.
//
// The result is a RegistrationPolicyRequester carrying the policy stored under consts.ClientRegistrationPolicyInternalKey
// and no counter key.
//
// The audience in step 4 is derived from the configured registration endpoint URL, as NewClientManagementToken derives
// it, and not from the request. The request URL is the fallback only when no endpoint URL is configured.
func (s *DefaultEndpointAuthStrategy) authenticateClientConfiguration(ctx context.Context, r *http.Request, tokenString, id string) (requester oauth2.Requester, err error) {
	// A token that is malformed below any prefix yields an empty signature, which can never be a legitimate lookup
	// key, so it is rejected here rather than spent on a storage round trip.
	signature := s.Strategy.ClientRegistrationTokenSignature(ctx, tokenString)

	if signature == "" {
		return nil, errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithHint("The provided credential does not appear to be a Client Registration Token."))
	}

	if requester, err = s.Store.GetClientRegistrationTokenSession(ctx, signature, &oauth2.DefaultSession{}); err != nil {
		return nil, tokenLookupError(err, errInvalidClientRegistrationToken)
	}

	if err = s.Strategy.ValidateClientRegistrationToken(ctx, requester, tokenString); err != nil {
		return nil, tokenLookupError(err, errInvalidClientRegistrationToken)
	}

	audience := oauth2.RequestURL(r)

	if endpoint := s.Config.GetRFC7591ClientRegistrationEndpointURL(ctx); len(endpoint) != 0 {
		audience = ClientConfigurationURL(endpoint, id)
	}

	// ASVS v5.0.0-8.2.2, v5.0.0-9.2.3: Access to a specific client is restricted. The token must have the URL of that
	// client as its audience.
	if !requester.GetGrantedAudience().Has(audience) {
		return nil, errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithHintf("The provided Client Registration Token is not permitted to be used at '%s'.", audience))
	}

	// Defense in depth: Storage is a public interface, and a session persisted by a route other than
	// NewClientManagementToken may not keep the client and the granted audience in sync. A nil client is rejected for
	// the same reason.
	// ASVS v5.0.0-8.2.2: Access to a specific client is restricted. The token must have been issued to that client.
	if client := requester.GetClient(); client == nil || client.GetID() != id {
		return nil, errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithHintf("The provided Client Registration Token is not permitted to manage the client with id '%s'.", id))
	}

	// The requester ID is the presented token's signature so a caller can delete this session later. The registration
	// branch does not do this: an access token's request ID has meaning of its own. The ID and the session are held
	// apart from the stored request, which a store may return to every caller.
	//
	// The stored policy was checked for 'pattern' rules when the client was registered.
	return newPolicyRequester(newDetachedRequester(requester, signature), consts.ClientRegistrationPolicyInternalKey, "", true), nil
}

// endpointToken extracts the token from a request's Authorization header. Exactly one such header must be present,
// followed by a non-empty token. dpop reports whether the DPoP scheme is permitted in addition to Bearer, and is true
// only for the client registration endpoint. The scheme is not returned: whether a DPoP proof is required is decided by
// the token's own binding.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-7.1
func endpointToken(r *http.Request, dpop bool) (token string, err error) {
	var scheme, value string

	if scheme, value, err = oauth2.AuthorizationCredentialFromRequest(r); err != nil {
		return "", err
	}

	if len(r.Header.Values(consts.HeaderAuthorization)) == 0 {
		return "", errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The request must contain an Authorization header."))
	}

	if value != "" {
		// ASVS v5.0.0-14.2.1: Tokens are not sent in the URL. The token is only read from the Authorization header.
		if strings.EqualFold(scheme, oauth2.BearerAccessToken) || (dpop && strings.EqualFold(scheme, oauth2.DPoPAccessToken)) {
			return value, nil
		}
	}

	if dpop {
		return "", errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The Authorization header must use the Bearer or DPoP scheme."))
	}

	return "", errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The Authorization header must use the Bearer scheme."))
}

type accessTokenSession struct {
	oauth2.DefaultSession
}

func (s *accessTokenSession) UnmarshalJSON(data []byte) (err error) {
	if err = json.Unmarshal(data, &s.DefaultSession); err != nil {
		return err
	}

	var stored struct {
		ExpiresAt                   map[oauth2.TokenType]time.Time `json:"ExpiresAt"`
		JWKThumbprint               string                         `json:"JWKThumbprint"`
		ClientCertificateThumbprint string                         `json:"ClientCertificateThumbprint"`
		JWTClaims                   *struct {
			Extra map[string]any `json:"Extra"`
		} `json:"JWTClaims"`
	}

	if err = json.Unmarshal(data, &stored); err != nil {
		return err
	}

	if len(s.ExpiresAt) == 0 {
		s.ExpiresAt = stored.ExpiresAt
	}

	if s.JWKThumbprint == "" {
		s.JWKThumbprint = stored.JWKThumbprint
	}

	if s.ClientCertificateThumbprint == "" {
		s.ClientCertificateThumbprint = stored.ClientCertificateThumbprint
	}

	if len(s.Extra) == 0 && stored.JWTClaims != nil {
		s.Extra = stored.JWTClaims.Extra
	}

	return nil
}

func (s *DefaultEndpointAuthStrategy) registrationEndpoints(ctx context.Context) (endpoints []string) {
	endpoints = []string{s.Config.GetRFC7591ClientRegistrationEndpointURL(ctx)}

	if provider, ok := s.Config.(oauth2.EndpointURLsProvider); ok {
		endpoints = append(endpoints, provider.GetEndpointURLs(ctx).MutualTLSAliases.Registration)
	}

	return endpoints
}

var (
	_ oauth2.ClientRegistrationEndpointAuthStrategy = (*DefaultEndpointAuthStrategy)(nil)
)
