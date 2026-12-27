// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"
	stderrors "errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// RefreshTokenTypeHandler validates a refresh token 'subject_token' or 'actor_token' and issues refresh tokens.
//
// A refresh token is only issued when the 'subject_token' is itself a refresh token, the case RFC 8693 Section 2.2.1
// describes of a client that needs access once the original credential is no longer valid, and the client opts in with
// GetAllowTokenExchangeRefreshToken. It never outlives the 'subject_token'. Issuing one rotates the 'subject_token' as
// the refresh token grant does, per RFC 9700 Section 4.14.2, unless oauth2.IsRefreshTokenRotationDisabledForRequest or
// RefreshTokenRotationOverrideClient disables rotation.
//
// A refresh token 'subject_token' is only accepted from the client it was issued to, and other than for an Identity
// Assertion JWT Authorization Grant or a JWT authorization grant only when that client opts in with
// GetAllowOwnRefreshTokenExchange. It may only request the audience and resources it was granted, per RFC 8707 Section
// 2.2.
// The issued refresh token is stored for the request the 'subject_token' was issued for, so that revoking the grant
// revokes it as RFC 7009 Section 2.1 describes, and is bound to the scope, audience and resources of the 'subject_token'
// rather than to those requested. It keeps the session of the 'subject_token' with the RFC 8693 Section 4.1 'act' claim
// of the exchange.
//
// RefreshTokenLifespan applies unless the client sets its own lifespan for the token exchange grant. A value of -1
// removes the configured limit, but the refresh token still expires with the 'subject_token'.
//
// When RFC 9396 authorization details are enabled, the refresh token carries the details granted to the
// 'subject_token' of the types the client may request.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.1
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
type RefreshTokenTypeHandler struct {
	Config oauth2.RFC8693ConfigProvider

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

	// TokenRevocationStorage rotates a refresh token 'subject_token' and revokes the grant of a rotated refresh token
	// presented as a 'subject_token' or 'actor_token'. A replayed refresh token, and an exchange which must rotate, are
	// refused with a server error when it is nil.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
	TokenRevocationStorage hoauth2.TokenRevocationStorage
}

// HandleTokenEndpointRequest implements RFC 8693 Section 2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.1
func (c *RefreshTokenTypeHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var session Session

	if session, err = exchangeSession(request); err != nil {
		return err
	}

	form := request.GetRequestForm()

	if form.Get(consts.FormParameterSubjectTokenType) != consts.TokenTypeRFC8693RefreshToken && form.Get(consts.FormParameterActorTokenType) != consts.TokenTypeRFC8693RefreshToken {
		return nil
	}

	if form.Get(consts.FormParameterActorTokenType) == consts.TokenTypeRFC8693RefreshToken {
		var unpacked map[string]any

		token := form.Get(consts.FormParameterActorToken)

		var actor oauth2.Requester

		priorActor := bindingOf(request.GetSession())

		if actor, unpacked, err = c.validate(ctx, request, token, tokenRoleActor); err != nil {
			return err
		}

		if err = inheritTokenBinding(ctx, c.Config, request, bindingOf(actor.GetSession()), tokenRoleActor, priorActor); err != nil {
			return err
		}

		session.SetActorToken(unpacked)
	}

	if form.Get(consts.FormParameterSubjectTokenType) == consts.TokenTypeRFC8693RefreshToken {
		var (
			original oauth2.Requester
			unpacked map[string]any
		)

		token := form.Get(consts.FormParameterSubjectToken)

		priorSubject := bindingOf(request.GetSession())

		if original, unpacked, err = c.validate(ctx, request, token, tokenRoleSubject); err != nil {
			return err
		}

		subjectTokenSession := original.GetSession()

		if err = inheritTokenBinding(ctx, c.Config, request, bindingOf(subjectTokenSession), tokenRoleSubject, priorSubject); err != nil {
			return err
		}

		session.SetSubjectToken(unpacked)
		session.SetSubject(subjectTokenSession.GetSubject())
		carryAuthenticationContext(session, sessionAuthentication(subjectTokenSession), oauth2.GetRequestedAuthenticationContextClaims(subjectTokenSession))
		carryIDTokenSubject(session, unpacked)
		session.SetSubjectRequester(original)
	}

	return nil
}

// PopulateTokenEndpointResponse implements RFC 8693 Section 2.2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1
func (c *RefreshTokenTypeHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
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

// CanSkipClientAuth indicates if client auth can be skipped.
func (c *RefreshTokenTypeHandler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. A token exchange is never made without client
	// authentication.
	return false
}

// CanHandleTokenEndpointRequest indicates if the token endpoint request can be handled.
func (c *RefreshTokenTypeHandler) CanHandleTokenEndpointRequest(_ context.Context, request oauth2.AccessRequester) bool {
	return request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthTokenExchange)
}

func (c *RefreshTokenTypeHandler) validate(ctx context.Context, request oauth2.AccessRequester, token string, role tokenRole) (original oauth2.Requester, claims map[string]any, err error) {
	if _, err = exchangeSession(request); err != nil {
		return nil, nil, err
	}

	client := request.GetClient()

	signature := c.RefreshTokenSignature(ctx, token)

	var or oauth2.Requester

	or, err = c.GetRefreshTokenSession(ctx, signature, newTokenSession(request.GetSession()))

	restoreTokenSession(or)

	switch {
	case err == nil:
		if err = c.ValidateRefreshToken(ctx, or, token); err != nil {
			return nil, nil, errExchangeTokenValidation(err)
		}
	case oauth2.IsOutermostError(err, oauth2.ErrInactiveToken):
		return nil, nil, c.handleRefreshTokenReuse(ctx, request, or, token, signature, role, err)
	default:
		return nil, nil, errExchangeTokenLookup(err)
	}

	if err = validateExchangeTokenPolicy(ctx, request, c.Config, c.Storage, c.GetScopeStrategy(ctx, client), audienceStrategy(ctx, c.Config, c.AudienceStrategy, client), resourceStrategy(ctx, c.Config, c.ResourceStrategy, client), or, role, true); err != nil {
		return nil, nil, err
	}

	if err = c.validateRefreshTokenUse(client, or); err != nil {
		return nil, nil, err
	}

	if err = c.validateManagedGrant(ctx, request, or, role); err != nil {
		return nil, nil, err
	}

	if err = c.validateIDTokenGrant(ctx, request, or, role); err != nil {
		return nil, nil, err
	}

	if role == tokenRoleSubject && IsIDJAGRequest(ctx, request, c.Config) {
		if err = c.validateIDJAGGrant(ctx, request, or); err != nil {
			return nil, nil, err
		}
	}

	// Convert to flat session with only access token claims.
	claims = tokenClaimsMap(or.GetSession())

	claims[consts.ClaimClientIdentifier] = or.GetClient().GetID()
	claims[consts.ClaimScope] = or.GetGrantedScopes()

	if expires := oauth2.GetRefreshTokenEffectiveExpiry(or.GetSession()); !expires.IsZero() {
		claims[consts.ClaimExpirationTime] = expires.Unix()
	}

	claims[consts.ClaimAudience] = oauth2.JoinGrantedAudienceAndResource(or.GetGrantedAudience(), or.GetGrantedResource())

	// An ID-JAG carries the authentication context of the login the refresh token was issued for (Section 4.3.3).
	if role == tokenRoleSubject && IsIDJAGRequest(ctx, request, c.Config) {
		maps.Copy(claims, authenticationContextClaims(or.GetSession()))
	}

	return or, claims, nil
}

func (c *RefreshTokenTypeHandler) validateManagedGrant(ctx context.Context, request oauth2.AccessRequester, or oauth2.Requester, role tokenRole) (err error) {
	if err = validateRefreshTokenGrant(ctx, c.Config, c.Storage, or); err != nil {
		return err
	}

	// The targets of an ID-JAG or JWT authorization grant may be those of another authorization server, and
	// validateIDJAGGrant checks an ID-JAG for this one.
	if role != tokenRoleSubject || IsIDJAGRequest(ctx, request, c.Config) || authorizationGrantType(ctx, request, c.Config) != nil {
		return nil
	}

	return validateRefreshTokenTargetScope(ctx, c.Config, request, or, request.GetRequestedAudience(), request.GetRequestedResource())
}

func (c *RefreshTokenTypeHandler) validateIDTokenGrant(ctx context.Context, request oauth2.AccessRequester, or oauth2.Requester, role tokenRole) (err error) {
	// OpenID Connect Core 1.0 Section 3.1.2.1 requires the 'openid' scope of an OpenID Connect request, so a grant
	// without it does not carry the authentication an ID Token states.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
	// ASVS v5.0.0-9.2.2: A token must be meant for the purpose it is used for. An ID Token is only issued from a grant
	// which has the 'openid' scope.
	if role == tokenRoleSubject && isIDTokenRequest(ctx, request, c.Config) && !or.GetGrantedScopes().Has(consts.ScopeOpenID) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("An ID Token can only be issued from a refresh token that was granted the '%s' scope.", consts.ScopeOpenID))
	}

	return nil
}

func (c *RefreshTokenTypeHandler) validateRefreshTokenUse(client oauth2.Client, or oauth2.Requester) (err error) {
	if oauth2.GetRefreshTokenModeForScopes(c.RefreshTokenScopes, c.RefreshTokenOnlineScopes, or.GetGrantedScopes()) == oauth2.RefreshTokenModeNone {
		return errors.WithStack(oauth2.ErrInvalidRequest.WithHintf("The refresh token was not granted scope %s and may thus not be used for token exchange.", strings.Join(c.refreshTokenScopeNames(), " or ")))
	}

	// A refresh token is only usable while its client may use the refresh_token grant, as ID-JAG draft 06 Section 4.3.3
	// validates a refresh token subject as the refresh_token grant would. validateExchangeTokenPolicy has established
	// the requesting client is that client.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.3.3
	// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. A refresh token is only accepted while the client
	// is registered for its grant type.
	if !client.GetGrantTypes().Has(consts.GrantTypeRefreshToken) {
		return errors.WithStack(oauth2.ErrInvalidRequest.WithHintf("The OAuth 2.0 Client the refresh token was issued to is not allowed to use authorization grant '%s'.", consts.GrantTypeRefreshToken))
	}

	return nil
}

func (c *RefreshTokenTypeHandler) handleRefreshTokenReuse(ctx context.Context, request oauth2.AccessRequester, or oauth2.Requester, token, signature string, role tokenRole, inactive error) (err error) {
	if or == nil {
		return errors.WithStack(oauth2.ErrServerError.
			WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
			WithDebug("GetRefreshTokenSession must return a value for 'oauth2.Requester' when returning 'ErrInactiveToken'."))
	}

	if err = c.ValidateRefreshToken(ctx, or, token); !hoauth2.IsIntactToken(err) {
		return errExchangeTokenValidation(err)
	}

	if or.GetClient().GetID() != request.GetClient().GetID() {
		return errors.WithStack(oauth2.ErrInvalidRequest.WithHintf("The refresh token presented as %s was not issued to the OAuth 2.0 client.", role.hint()))
	}

	if c.TokenRevocationStorage == nil {
		return errors.WithStack(oauth2.ErrServerError.WithDebug("The refresh token was reused but the handler has no TokenRevocationStorage to revoke its grant."))
	}

	// ASVS v5.0.0-10.4.5: Replay of a refresh token is mitigated. All tokens of the grant are revoked when a refresh
	// token which was already used is presented.
	if err = hoauth2.RevokeRefreshTokenFamily(ctx, c.TokenRevocationStorage, signature, or); err != nil {
		return errors.WithStack(err)
	}

	return errors.WithStack(oauth2.ErrInvalidRequest.WithHint("Token is not valid or has expired.").WithWrap(inactive).WithDebugError(inactive))
}

func (c *RefreshTokenTypeHandler) validateIDJAGGrant(ctx context.Context, request oauth2.AccessRequester, original oauth2.Requester) (err error) {
	// The requested values have the meaning of the Authorization Server the audience identifies, so the relationship
	// governs them and the comparison with the refresh token applies only when that is this server (Section 4.3.3).
	audiences, err := c.ownAudience(ctx, request)

	switch {
	case err != nil:
		return err
	case audiences == nil:
		return nil
	}

	client := request.GetClient()

	audience := audienceStrategy(ctx, c.Config, c.AudienceStrategy, client)

	// This server is a recognized target, so an audience the client may not use is denied (Section 4.3.4.3).
	// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. The audience must be one the client is
	// registered for.
	if err = audience(client.GetAudience(), audiences); err != nil {
		return errors.WithStack(oauth2.ErrAccessDenied.WithHint("The OAuth 2.0 Client is not authorized for the requested audience.").WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. The audience can not exceed that granted to the
	// refresh token.
	if err = audience(original.GetGrantedAudience(), audiences); err != nil {
		return errors.WithStack(oauth2.ErrAccessDenied.WithHint("The refresh token is not authorized for the requested audience.").WithWrap(err).WithDebugError(err))
	}

	resource := resourceStrategy(ctx, c.Config, c.ResourceStrategy, client)

	// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. The resources must be ones the client is
	// registered for.
	if err = resource(client.GetResource(), request.GetRequestedResource()); err != nil {
		return errors.WithStack(err)
	}

	// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. The resources can not exceed those granted to
	// the refresh token.
	if err = resource(original.GetGrantedResource(), request.GetRequestedResource()); err != nil {
		return errors.WithStack(err)
	}

	strategy := c.GetScopeStrategy(ctx, client)

	if err = validateSubjectTokenScope(request, original.GetGrantedScopes()); err != nil {
		return err
	}

	if err = validateRefreshTokenTargetScope(ctx, c.Config, request, original, audiences, request.GetRequestedResource()); err != nil {
		return err
	}

	for _, scope := range request.GetRequestedScopes() {
		// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. It may only request the scopes it is
		// registered for.
		if !strategy(client.GetScopes(), scope) {
			return errors.WithStack(oauth2.ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	if len(request.GetRequestedAuthorizationDetails()) != 0 {
		var details oauth2.AuthorizationDetails

		if details, err = oauth2.AssignAuthorizationDetails(ctx, c.Config, request, original.GetGrantedAuthorizationDetails()); err != nil {
			return err
		}

		request.SetRequestedAuthorizationDetails(details)
	}

	return nil
}

// ownAudience returns the audience to compare with the refresh token when the requested 'audience' identifies this
// server, by its issuer identifier or an alias the relationship resolves to it (Section 4.3), and nil otherwise.
func (c *RefreshTokenTypeHandler) ownAudience(ctx context.Context, request oauth2.AccessRequester) (audiences []string, err error) {
	config, ok := c.Config.(oauth2.IssuerProvider)
	if !ok {
		return nil, nil
	}

	issuer := config.GetIssuer(ctx)
	requested := request.GetRequestedAudience()

	switch {
	case issuer == "":
		return nil, nil
	case slices.Contains(requested, issuer):
		return requested, nil
	case len(requested) != 1:
		return nil, nil
	}

	store, ok := c.Storage.(IDJAGRelationshipStorage)
	if !ok {
		return nil, nil
	}

	relationship, err := store.GetIDJAGRelationship(ctx, request, requested[0])

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return nil, nil
	case err != nil:
		if _, ok := stderrors.AsType[*oauth2.RFC6749Error](err); ok {
			return nil, errorsx.WithStack(err)
		}

		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	case relationship == nil || relationship.Issuer != issuer:
		return nil, nil
	}

	return []string{issuer}, nil
}

//nolint:gocyclo
func (c *RefreshTokenTypeHandler) issue(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if err = requireSubjectToken(request); err != nil {
		return err
	}

	if err = requireActorToken(request); err != nil {
		return err
	}

	// Apply the same refresh-token gating that AccessTokenTypeHandler.getRefreshTokenMode applies, but as an error
	// rather than a silent skip: when a client EXPLICITLY requests a refresh token via 'requested_token_type', the
	// AS must refuse with the spec-appropriate code if policy disallows it rather than silently downgrading.
	// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. A credential which is not a refresh token can
	// not be exchanged for one.
	if !isRefreshTokenSubject(request) {
		return errors.WithStack(oauth2.ErrInvalidRequest.WithHintf("A refresh token can only be issued by a token exchange whose '%s' is a refresh token.", consts.FormParameterSubjectToken))
	}

	// ASVS v5.0.0-8.2.1: Access is restricted to those with permission. A refresh token is only issued to a client
	// which is configured to permit it.
	if !allowsRefreshTokenIssuance(request.GetClient()) {
		return errRefreshTokenIssuance()
	}

	// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. A refresh token is only issued to a client
	// registered for its grant type.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeRefreshToken) {
		return errors.WithStack(oauth2.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not registered for the '%s' grant type and so cannot be issued a refresh token via token exchange.", consts.GrantTypeRefreshToken))
	}

	mode := oauth2.GetRefreshTokenModeForScopes(c.RefreshTokenScopes, c.RefreshTokenOnlineScopes, request.GetGrantedScopes())

	if mode == oauth2.RefreshTokenModeNone {
		return errors.WithStack(oauth2.ErrInvalidScope.WithHintf("The token exchange request was not granted any of the scopes (%s) required by the authorization server to issue a refresh token.", strings.Join(c.refreshTokenScopeNames(), ", ")))
	}

	var subject oauth2.Requester

	if subject, err = linkSubjectRefreshTokenGrant(request); err != nil {
		return err
	}

	var jtis []oauth2.TokenExchangeCustomJWT

	if jtis, err = presentedTokenJTIs(ctx, c.Config, c.Storage, request); err != nil {
		return err
	}

	var subjectSignature string

	rotate := rotatesSubjectRefreshToken(ctx, c.Config, request)

	if rotate {
		if subjectSignature, err = beginSubjectRefreshTokenRotation(ctx, c.CoreStrategy, c.TokenRevocationStorage, request); err != nil {
			return err
		}
	}

	recordSubjectTokenDeadline(ctx, c.Config, request, subject, rotate)
	oauth2.RecordRefreshTokenMode(request.GetSession(), mode)

	rtLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeTokenExchange, oauth2.RefreshToken, c.RefreshTokenLifespan)
	request.GetSession().SetExpiresAt(oauth2.RefreshToken, refreshTokenExpiry(ctx, c.Config, request, rtLifespan))

	var token, signature string

	if token, signature, err = c.GenerateRefreshToken(ctx, request); err != nil {
		return errors.WithStack(oauth2.ErrServerError.WithDebugError(err))
	}

	var requester oauth2.Requester

	if requester, err = sanitizeRefreshTokenRequester(request, subject); err != nil {
		return err
	}

	oauth2.RecordRefreshTokenMode(requester.GetSession(), oauth2.GetRefreshTokenModeForScopes(c.RefreshTokenScopes, c.RefreshTokenOnlineScopes, requester.GetGrantedScopes()))

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
	if oauth2.IsAuthorizationDetailsEnabled(ctx, c.Config) {
		grant := grantedAuthorizationDetails(ctx, c.Config, request)

		requester.SetRequestedAuthorizationDetails(grant)
		requester.SetGrantedAuthorizationDetails(grant)
	}

	mark := func(ctx context.Context) error {
		return markTokenJTIs(ctx, c.Storage, jtis)
	}

	create := func(ctx context.Context) (err error) {
		if signature == "" {
			return nil
		}

		if err = propagateGrant(ctx, c.Config, c.Storage, request, request.GetSession(), requester.GetSession()); err != nil {
			return err
		}

		// This exchange issues a refresh token only, so there is no paired access token signature to record.
		if err = c.CreateRefreshTokenSession(ctx, signature, "", requester); err != nil {
			return errors.WithStack(oauth2.ErrServerError.WithDebugError(err))
		}

		return nil
	}

	switch {
	case rotate:
		err = commitSubjectRefreshTokenRotation(ctx, c.TokenRevocationStorage, request, subjectSignature, mark, create)
	case len(jtis) != 0:
		err = createInTransaction(ctx, c.Storage, mark, create)
	default:
		err = create(ctx)
	}

	if err != nil {
		return err
	}

	response.SetAccessToken(token)
	response.SetTokenType(oauth2.RFC8693NAToken)

	if !request.GetSession().GetExpiresAt(oauth2.RefreshToken).IsZero() {
		response.SetExpiresIn(c.GetExpiresIn(request, oauth2.RefreshToken, rtLifespan, oauth2.GetClock(ctx, c.Config).NowUTC()))
	}

	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.1
	response.SetScopes(requester.GetGrantedScopes())
	response.SetExtra(consts.FormParameterIssuedTokenType, consts.TokenTypeRFC8693RefreshToken)

	return nil
}

// GetScopeStrategy returns the locally-configured scope strategy if set, otherwise the one from Config.
func (c *RefreshTokenTypeHandler) GetScopeStrategy(ctx context.Context, client oauth2.Client) oauth2.ScopeStrategy {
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
func (c *RefreshTokenTypeHandler) GetExpiresIn(r oauth2.Requester, key oauth2.TokenType, defaultLifespan time.Duration, now time.Time) time.Duration {
	if r.GetSession().GetExpiresAt(key).IsZero() {
		return defaultLifespan
	}

	return time.Duration(r.GetSession().GetExpiresAt(key).UnixNano() - now.UnixNano())
}

// GrantTypesSupported returns nil because the handler only augments another grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *RefreshTokenTypeHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *RefreshTokenTypeHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *RefreshTokenTypeHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns the configured refresh token type identifier when it is issuable.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *RefreshTokenTypeHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return IssuableTokenTypes(ctx, c.Config, func(identifier string, _ oauth2.RFC8693TokenType) bool {
		return c.issues(identifier)
	})
}

func (c *RefreshTokenTypeHandler) issues(identifier string) bool {
	return identifier == consts.TokenTypeRFC8693RefreshToken
}

func (c *RefreshTokenTypeHandler) refreshTokenScopeNames() (names []string) {
	return append(append(make([]string, 0, len(c.RefreshTokenScopes)+len(c.RefreshTokenOnlineScopes)), c.RefreshTokenScopes...), c.RefreshTokenOnlineScopes...)
}

var (
	_ oauth2.TokenEndpointHandler = (*RefreshTokenTypeHandler)(nil)
)
