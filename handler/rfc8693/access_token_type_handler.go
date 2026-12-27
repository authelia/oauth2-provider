// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// AccessTokenTypeHandler validates an access token 'subject_token' or 'actor_token' and issues access tokens.
//
// An issued access token, and any refresh token issued with it, never outlives the 'subject_token', as RFC 8693
// Section 5 suggests a limited token lifetime to mitigate abuse of delegated rights. A refresh token is only issued
// with the access token when the 'subject_token' is itself a refresh token and the client opts in with
// GetAllowTokenExchangeRefreshToken: RFC 8693 Section 2.2.1 states one will typically not be issued when a temporary
// credential is exchanged for another. Issuing one rotates the 'subject_token' as the refresh token grant does, per RFC
// 9700 Section 4.14.2, unless oauth2.IsRefreshTokenRotationDisabledForRequest or RefreshTokenRotationOverrideClient
// disables rotation.
//
// A refresh token 'subject_token' is only accepted from a client which opts in with GetAllowOwnRefreshTokenExchange,
// and may only request the audience and resources it was granted, per RFC 8707 Section 2.2. A request which names
// neither is issued for the audience and resources the refresh token was granted.
// The access token is issued for the request the refresh token was issued for, so that revoking the grant revokes it as
// RFC 7009 Section 2.1 describes, and the storage rotating that refresh token revokes it as it does any access token of
// the request. A refresh token issued with it is bound to the scope, audience and resources of the 'subject_token'
// rather than to those of the access token, and keeps the session of the 'subject_token' with the RFC 8693 Section 4.1
// 'act' claim of the exchange.
//
// AccessTokenLifespan and RefreshTokenLifespan apply unless the client sets its own lifespans for the token exchange
// grant. A RefreshTokenLifespan of -1 removes the configured limit, but the refresh token still expires with the
// 'subject_token'.
//
// When RFC 9396 authorization details are enabled, the access token carries the details granted to an access token or
// refresh token 'subject_token', of the types the client may request, as oauth2.AssignAuthorizationDetails assigns
// them for any 'authorization_details' parameter. TokenExchangeGrantHandler assigns them, so it must be registered with
// this handler. A refresh token issued with it keeps every such granted detail. The details of an 'actor_token' are
// never carried.
//
// TokenExchangeGrantHandler does not consume the 'jti' of a single-use 'subject_token' or 'actor_token'. This handler
// marks it used in the transaction that stores the issued tokens, and any other token type handler which issues a
// token MUST call ConsumeTokenJTIs once every check that can refuse the request has passed.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.1
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
type AccessTokenTypeHandler struct {
	Config oauth2.RFC8693ConfigProvider

	AccessTokenLifespan  time.Duration
	RefreshTokenLifespan time.Duration

	RefreshTokenScopes []string

	// RefreshTokenOnlineScopes are the scopes which give a grant without any of the RefreshTokenScopes an online refresh
	// token; see oauth2.RefreshTokenModeOnline. Disabled when empty.
	RefreshTokenOnlineScopes []string

	ScopeStrategy oauth2.ScopeStrategy

	// AudienceStrategy and ResourceStrategy match the targets of an exchange against the client and the subject token.
	// They must be the same as those of the TokenExchangeGrantHandler, which this handler cannot see, or a target the
	// request omits is checked under a different policy than one it names. The Config ones apply when nil.
	AudienceStrategy oauth2.AudienceStrategy
	ResourceStrategy oauth2.ResourceStrategy

	hoauth2.CoreStrategy

	Storage

	// TokenRevocationStorage rotates a refresh token 'subject_token' and revokes its grant when it is replayed. An
	// exchange which must rotate is refused with a server error when it is nil.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
	TokenRevocationStorage hoauth2.TokenRevocationStorage
}

// HandleTokenEndpointRequest implements RFC 8693 Section 2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.1
func (c *AccessTokenTypeHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var session Session

	if session, err = exchangeSession(request); err != nil {
		return err
	}

	form := request.GetRequestForm()

	if form.Get(consts.FormParameterSubjectTokenType) != consts.TokenTypeRFC8693AccessToken && form.Get(consts.FormParameterActorTokenType) != consts.TokenTypeRFC8693AccessToken {
		return nil
	}

	var claims map[string]any

	if form.Get(consts.FormParameterActorTokenType) == consts.TokenTypeRFC8693AccessToken {
		token := form.Get(consts.FormParameterActorToken)

		var actor oauth2.Requester

		priorActor := bindingOf(request.GetSession())

		if actor, claims, err = c.validate(ctx, request, token, tokenRoleActor); err != nil {
			return err
		}

		if err = inheritTokenBinding(ctx, c.Config, request, bindingOf(actor.GetSession()), tokenRoleActor, priorActor); err != nil {
			return err
		}

		session.SetActorToken(claims)
	}

	if form.Get(consts.FormParameterSubjectTokenType) == consts.TokenTypeRFC8693AccessToken {
		token := form.Get(consts.FormParameterSubjectToken)

		var original oauth2.Requester

		priorSubject := bindingOf(request.GetSession())

		if original, claims, err = c.validate(ctx, request, token, tokenRoleSubject); err != nil {
			return err
		}

		subjectTokenSession := original.GetSession()

		if err = inheritTokenBinding(ctx, c.Config, request, bindingOf(subjectTokenSession), tokenRoleSubject, priorSubject); err != nil {
			return err
		}

		session.SetSubjectToken(claims)
		session.SetSubject(subjectTokenSession.GetSubject())
		carryAuthenticationContext(session, sessionAuthentication(subjectTokenSession), oauth2.GetRequestedAuthenticationContextClaims(subjectTokenSession))
		session.SetSubjectRequester(original)
	}

	return nil
}

// PopulateTokenEndpointResponse implements RFC 8693 Section 2.2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1
func (c *AccessTokenTypeHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	if _, err = exchangeSession(request); err != nil {
		return err
	}

	form := request.GetRequestForm()
	requestedTokenType := form.Get(consts.FormParameterRequestedTokenType)

	if requestedTokenType == "" {
		requestedTokenType = c.Config.GetDefaultRFC8693RequestedTokenType(ctx)
	}

	if !c.issues(requestedTokenType) {
		return nil
	}

	if err = c.issue(ctx, request, response); err != nil {
		return err
	}

	return nil
}

// CanHandleAuthorizationDetails implements oauth2.AuthorizationDetailsTokenEndpointHandler. It accepts the RFC 9396
// 'authorization_details' parameter of a token exchange requesting an access token, which is assigned from the
// details granted to the 'subject_token'.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
func (c *AccessTokenTypeHandler) CanHandleAuthorizationDetails(ctx context.Context, request oauth2.AccessRequester) bool {
	return c.issues(requestedTokenTypeIdentifier(ctx, request, c.Config))
}

// CanSkipClientAuth indicates if client auth can be skipped.
func (c *AccessTokenTypeHandler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. A token exchange is never made without client
	// authentication.
	return false
}

// CanHandleTokenEndpointRequest indicates if the token endpoint request can be handled.
func (c *AccessTokenTypeHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) bool {
	return request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthTokenExchange)
}

func (c *AccessTokenTypeHandler) validate(ctx context.Context, request oauth2.AccessRequester, token string, role tokenRole) (original oauth2.Requester, claims map[string]any, err error) {
	if _, err = exchangeSession(request); err != nil {
		return nil, nil, err
	}

	client := request.GetClient()

	signature := c.AccessTokenSignature(ctx, token)

	original, err = c.GetAccessTokenSession(ctx, signature, newTokenSession(request.GetSession()))

	restoreTokenSession(original)

	if err != nil {
		return nil, nil, errExchangeTokenLookup(err)
	} else if err = c.ValidateAccessToken(ctx, original, token); err != nil {
		return nil, nil, errExchangeTokenValidation(err)
	}

	if err = validateExchangeTokenPolicy(ctx, request, c.Config, c.Storage, c.GetScopeStrategy(ctx, client), audienceStrategy(ctx, c.Config, c.AudienceStrategy, client), resourceStrategy(ctx, c.Config, c.ResourceStrategy, client), original, role, false); err != nil {
		return nil, nil, err
	}

	// Convert to flat session with only access token claims.
	claims = tokenClaimsMap(original.GetSession())

	claims[consts.ClaimClientIdentifier] = original.GetClient().GetID()
	claims[consts.ClaimScope] = original.GetGrantedScopes()

	if expires := original.GetSession().GetExpiresAt(oauth2.AccessToken); !expires.IsZero() {
		claims[consts.ClaimExpirationTime] = expires.Unix()
	}

	claims[consts.ClaimAudience] = oauth2.JoinGrantedAudienceAndResource(original.GetGrantedAudience(), original.GetGrantedResource())

	return original, claims, nil
}

//nolint:gocyclo
func (c *AccessTokenTypeHandler) issue(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if err = requireSubjectToken(request); err != nil {
		return err
	}

	if err = requireActorToken(request); err != nil {
		return err
	}

	var subject oauth2.Requester

	if subject, err = linkSubjectRefreshTokenGrant(request); err != nil {
		return err
	}

	var jtis []oauth2.TokenExchangeCustomJWT

	if jtis, err = presentedTokenJTIs(ctx, c.Config, c.Storage, request); err != nil {
		return err
	}

	grant := grantedAuthorizationDetails(ctx, c.Config, request)

	mode := c.getRefreshTokenMode(request)
	issueRefreshToken := mode != oauth2.RefreshTokenModeNone

	oauth2.RecordRefreshTokenMode(request.GetSession(), mode)

	var subjectSignature string

	rotate := issueRefreshToken && rotatesSubjectRefreshToken(ctx, c.Config, request)

	if rotate {
		if subjectSignature, err = beginSubjectRefreshTokenRotation(ctx, c.CoreStrategy, c.TokenRevocationStorage, request); err != nil {
			return err
		}
	}

	clock := oauth2.GetClock(ctx, c.Config)
	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeTokenExchange, oauth2.AccessToken, c.AccessTokenLifespan)

	request.GetSession().SetExpiresAt(oauth2.AccessToken, capToSubjectTokenExpiry(ctx, c.Config, request, clock.NowUTC().Add(atLifespan)))

	var token, signature string

	if token, signature, err = c.GenerateAccessToken(ctx, request); err != nil {
		return err
	}

	mark := func(ctx context.Context) error {
		return markTokenJTIs(ctx, c.Storage, jtis)
	}

	create := func(ctx context.Context) (err error) {
		if err = propagateGrant(ctx, c.Config, c.Storage, request, request.GetSession()); err != nil {
			return err
		}

		if err = c.CreateAccessTokenSession(ctx, signature, request.Sanitize([]string{})); err != nil {
			return err
		}

		if !issueRefreshToken {
			return nil
		}

		var refresh, refreshSignature string

		recordSubjectTokenDeadline(ctx, c.Config, request, subject, rotate)
		request.GetSession().SetExpiresAt(oauth2.RefreshToken, refreshTokenExpiry(ctx, c.Config, request, oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeTokenExchange, oauth2.RefreshToken, c.RefreshTokenLifespan)))

		if refresh, refreshSignature, err = c.GenerateRefreshToken(ctx, request); err != nil {
			return errors.WithStack(oauth2.ErrServerError.WithDebugError(err))
		}

		if refreshSignature != "" {
			var requester oauth2.Requester

			if requester, err = sanitizeRefreshTokenRequester(request, subject); err != nil {
				return err
			}

			oauth2.RecordRefreshTokenMode(requester.GetSession(), oauth2.GetRefreshTokenModeForScopes(c.RefreshTokenScopes, c.RefreshTokenOnlineScopes, requester.GetGrantedScopes()))

			if id, grants := subjectGrant(ctx, c.Config, c.Storage, subject.GetSession()); grants != nil {
				recordGrant(requester.GetSession(), id, subject.GetSession())
			}

			// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
			requester.SetRequestedAuthorizationDetails(grant)
			requester.SetGrantedAuthorizationDetails(grant)

			if err = c.CreateRefreshTokenSession(ctx, refreshSignature, signature, requester); err != nil {
				return errors.WithStack(oauth2.ErrServerError.WithDebugError(err))
			}
		}

		response.SetExtra(consts.FormParameterRefreshToken, refresh)

		return nil
	}

	switch {
	case rotate:
		err = commitSubjectRefreshTokenRotation(ctx, c.TokenRevocationStorage, request, subjectSignature, mark, create)
	case issueRefreshToken, len(jtis) != 0:
		err = createInTransaction(ctx, c.Storage, mark, create)
	default:
		err = create(ctx)
	}

	if err != nil {
		return err
	}

	response.SetAccessToken(token)
	response.SetTokenType(oauth2.BearerAccessToken)
	response.SetExpiresIn(c.GetExpiresIn(request, oauth2.AccessToken, atLifespan, clock.NowUTC()))
	response.SetScopes(request.GetGrantedScopes())
	response.SetExtra(consts.FormParameterIssuedTokenType, consts.TokenTypeRFC8693AccessToken)

	if details := request.GetGrantedAuthorizationDetails(); len(details) != 0 {
		response.SetExtra(consts.AccessResponseAuthorizationDetails, details)
	}

	return nil
}

func (c *AccessTokenTypeHandler) getRefreshTokenMode(request oauth2.Requester) (mode oauth2.RefreshTokenMode) {
	client := request.GetClient()

	// ASVS v5.0.0-10.4.4, v5.0.0-10.4.11: A client is only assigned what it requires. A refresh token is only issued to
	// a client which is permitted one and has the grant type.
	if !isRefreshTokenSubject(request) || !allowsRefreshTokenIssuance(client) || !client.GetGrantTypes().Has(consts.GrantTypeRefreshToken) {
		return oauth2.RefreshTokenModeNone
	}

	return oauth2.GetRefreshTokenModeForScopes(c.RefreshTokenScopes, c.RefreshTokenOnlineScopes, request.GetGrantedScopes())
}

// GetScopeStrategy returns the locally-configured scope strategy if set, otherwise the one from Config.
func (c *AccessTokenTypeHandler) GetScopeStrategy(ctx context.Context, client oauth2.Client) oauth2.ScopeStrategy {
	if client != nil {
		if p, ok := client.(oauth2.ScopeStrategyProvider); ok {
			if strategy := p.GetScopeStrategy(ctx); strategy != nil {
				return strategy
			}
		}
	}

	if c.ScopeStrategy != nil {
		return c.ScopeStrategy
	}

	return c.Config.GetScopeStrategy(ctx)
}

// GetExpiresIn returns the time remaining until the session's expiration of the given token type, or the default
// lifespan when the session has none.
func (c *AccessTokenTypeHandler) GetExpiresIn(r oauth2.Requester, key oauth2.TokenType, defaultLifespan time.Duration, now time.Time) time.Duration {
	if r.GetSession().GetExpiresAt(key).IsZero() {
		return defaultLifespan
	}

	return time.Duration(r.GetSession().GetExpiresAt(key).UnixNano() - now.UnixNano())
}

// GrantTypesSupported returns nil because the handler only augments another grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *AccessTokenTypeHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *AccessTokenTypeHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *AccessTokenTypeHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns the configured access token type identifier when it is issuable.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *AccessTokenTypeHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return IssuableTokenTypes(ctx, c.Config, func(identifier string, _ oauth2.RFC8693TokenType) bool {
		return c.issues(identifier)
	})
}

func (c *AccessTokenTypeHandler) issues(identifier string) bool {
	return identifier == consts.TokenTypeRFC8693AccessToken
}

var (
	_ oauth2.TokenEndpointHandler                     = (*AccessTokenTypeHandler)(nil)
	_ oauth2.AuthorizationDetailsTokenEndpointHandler = (*AccessTokenTypeHandler)(nil)
)
