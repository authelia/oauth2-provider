// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewRPInitiatedLogoutRequest parses and validates a request to the OpenID Connect end session endpoint.
//
// It resolves the client from the 'client_id' parameter, the 'id_token_hint' parameter, or both; validates the
// 'id_token_hint' when present, permitting it to be expired; and validates 'post_logout_redirect_uri' against the
// client's registered post logout redirect URIs. The validated 'post_logout_redirect_uri' is only exposed when a valid
// 'id_token_hint' was supplied, unless a PostLogoutRedirectWithoutIDTokenHintProvider permits otherwise.
//
// It does not authenticate the client: the end session endpoint is a front channel endpoint reached via the user
// agent. It does not end any session and does not write a response; the caller decides whether to confirm the logout
// with the End-User, terminates its own session, and redirects.
//
// On any error the returned requester's post logout redirect URI is nil, so an error can never be redirected to an
// unvalidated URI. A single-valued parameter included more than once in the query or in the body is refused with
// ErrInvalidRequest; one included once in each is read from the body.
//
// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html
func (f *Fosite) NewRPInitiatedLogoutRequest(ctx context.Context, r *http.Request) (requester RPInitiatedLogoutRequester, err error) {
	request := NewRPInitiatedLogoutRequest()

	// ASVS v5.0.0-4.1.4: Only the GET and POST methods, which the specification requires, are accepted.
	switch r.Method {
	case http.MethodGet, http.MethodPost:
		break
	default:
		return request, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'GET' or 'POST'.", r.Method))
	}

	ctx = context.WithValue(ctx, RequestContextKey, r)

	// ASVS v5.0.0-15.2.2: The size of the request is limited before it is parsed.
	if err = f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, RPInitiatedLogoutRequestMaxLengthProvider.GetRPInitiatedLogoutRequestMaxLength, defaultRPInitiatedLogoutRequestMaxLength), http.StatusBadRequest); err != nil {
		return request, err
	}

	// ASVS v5.0.0-15.3.7: A repeated parameter is refused as its value would be ambiguous.
	if err = validateRequestQueryAndBodyParametersNotRepeated(r); err != nil {
		return request, err
	}

	request.Form = r.Form
	request.IDTokenHint = r.Form.Get(consts.FormParameterIDTokenHint)
	request.LogoutHint = r.Form.Get(consts.FormParameterLogoutHint)
	request.State = r.Form.Get(consts.FormParameterState)
	request.UILocales = splitSpaceDelimited(r.Form.Get(consts.FormParameterUILocales))

	if err = f.resolveRPInitiatedLogoutClient(ctx, request); err != nil {
		return NewRPInitiatedLogoutRequest(), err
	}

	// ASVS v5.0.0-10.6.2: The 'id_token_hint' is validated so that a forged logout request can be told apart. The
	// application must ask for confirmation when there is none.
	if err = f.validateRPInitiatedLogoutIDTokenHint(ctx, request); err != nil {
		return NewRPInitiatedLogoutRequest(), err
	}

	if err = f.validateRPInitiatedLogoutRedirectURI(ctx, request); err != nil {
		return NewRPInitiatedLogoutRequest(), err
	}

	return request, nil
}

func (f *Fosite) resolveRPInitiatedLogoutClient(ctx context.Context, request *RPInitiatedLogoutRequest) (err error) {
	clientID := request.Form.Get(consts.FormParameterClientID)

	if clientID == "" {
		if request.IDTokenHint == "" {
			return nil
		}

		// As no client_id was provided derive one from the hint. This parse is UNVERIFIED and its claims are discarded;
		// they exist only to discover which client's keys to verify against below.
		if clientID, err = f.unsafeRPInitiatedLogoutClientID(ctx, request.IDTokenHint); err != nil {
			return err
		}
	}

	var client Client

	if client, err = GetClient(ctx, f.Config, f.Store, clientID); err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(withOpenIDFederationLookupHint(err, ErrInvalidClient.WithHint("The provided 'client_id' is unknown.").WithWrap(err).WithDebugError(err)))
	}

	request.Client = client

	return nil
}

func (f *Fosite) unsafeRPInitiatedLogoutClientID(ctx context.Context, hint string) (clientID string, err error) {
	strategy := f.Config.GetIDTokenValidationStrategy(ctx)

	if strategy == nil {
		return "", errorsx.WithStack(ErrServerError.WithDebug("Failed to validate the 'id_token_hint' because the ID Token validation strategy is not configured."))
	}

	var claims jwt.MapClaims

	// The client is not known yet; that is what this parse is for. An empty requester is supplied rather than nil so
	// implementations can rely on the requester itself always being present.
	if claims, err = strategy.ValidateIDToken(ctx, NewRequest(), hint, WithAllowUnverified()); err != nil {
		if failure, ok := IssuerKeySourceFailure(err); ok {
			return "", errorsx.WithStack(failure)
		}

		return "", errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' could not be decoded.").WithWrap(err).WithDebugError(err))
	}

	if azp, ok := claims[consts.ClaimAuthorizedParty].(string); ok && azp != "" {
		return azp, nil
	}

	var aud jwt.ClaimStrings

	if aud, err = claims.GetAudience(); err != nil || len(aud) != 1 {
		return "", errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' does not identify a single client. Provide the 'client_id' parameter."))
	}

	return aud[0], nil
}

// validateRPInitiatedLogoutIDTokenHint verifies the 'id_token_hint' signature and applies the claim policy. The
// expiration check is deliberately disabled: the hint identifies the session the Relying Party is asking to end and
// is expected to be expired.
func (f *Fosite) validateRPInitiatedLogoutIDTokenHint(ctx context.Context, request *RPInitiatedLogoutRequest) (err error) {
	if request.IDTokenHint == "" {
		return nil
	}

	var claims jwt.MapClaims

	if claims, err = f.validateIDTokenHintForClient(ctx, request.Client, request.IDTokenHint, 0); err != nil {
		return err
	}

	request.IDTokenHintClaims = claims

	return nil
}

// validateIDTokenHintForClient verifies an 'id_token_hint' was issued by this issuer to the client and identifies a
// subject. An expired hint is accepted for up to maxAgeAfterExp past its 'exp', or indefinitely when maxAgeAfterExp is
// 0.
func (f *Fosite) validateIDTokenHintForClient(ctx context.Context, client Client, hint string, maxAgeAfterExp time.Duration) (claims jwt.MapClaims, err error) {
	strategy := f.Config.GetIDTokenValidationStrategy(ctx)

	if strategy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("Failed to validate the 'id_token_hint' because the ID Token validation strategy is not configured."))
	}

	issuer := f.Config.GetIssuer(ctx)

	// An empty issuer would silently skip the 'iss' check below, accepting a hint issued by anyone. Refuse to validate
	// at all rather than validate weakly.
	if issuer == "" {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("Failed to validate the 'id_token_hint' because the issuer is not configured."))
	}

	opts := IDTokenValidationClientOpts(ctx, f.Config, client)

	// ASVS v5.0.0-9.1.1: The signature of the hint is verified with the keys for the client before its claims are
	// trusted.
	if claims, err = strategy.ValidateIDToken(ctx, &Request{Client: client}, hint, append([]IDTokenValidationOpt{WithAllowExpired(), WithIDTokenHint()}, opts...)...); err != nil {
		if failure, ok := IssuerKeySourceFailure(err); ok {
			return nil, errorsx.WithStack(failure)
		}

		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' could not be validated.").WithWrap(err).WithDebugError(err))
	}

	clientID := client.GetID()

	clock := GetClock(ctx, f.Config)

	// ASVS v5.0.0-9.2.3: The hint must have been issued by this issuer to the client.
	if err = claims.Valid(
		jwt.ValidateTimeFunc(clock.NowUTC),
		// MISS ASVS v5.0.0-9.2.1: A token must only be accepted within its validity period. An expired hint is
		// accepted, as the specification recommends, because the session can outlive the ID Token. The time since it
		// expired can be limited.
		jwt.ValidateIgnoreExpiration(),
		jwt.ValidateClockSkew(NewIDTokenValidationOpts(opts...).ClockSkew),
		jwt.ValidateIssuer(issuer),
		jwt.ValidateAudienceAny(clientID),
	); err != nil {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' claims could not be validated.").WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-9.2.3: A hint which was issued to another client is refused.
	if azp, present := claims[consts.ClaimAuthorizedParty]; present && azp != clientID {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' was not issued to the requesting client."))
	}

	if sub, ok := claims[consts.ClaimSubject].(string); !ok || sub == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' is missing the 'sub' claim."))
	}

	// ASVS v5.0.0-9.2.1: The time since the hint expired is limited when a maximum is set.
	if maxAgeAfterExp > 0 {
		exp, errExp := claims.GetExpirationTime()

		if errExp != nil || exp == nil || clock.NowUTC().After(exp.Add(maxAgeAfterExp)) {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'id_token_hint' expired too long ago to be accepted."))
		}
	}

	return claims, nil
}

func (f *Fosite) validateRPInitiatedLogoutRedirectURI(ctx context.Context, request *RPInitiatedLogoutRequest) (err error) {
	raw := request.Form.Get(consts.FormParameterPostLogoutRedirectURI)

	if raw == "" {
		return nil
	}

	if request.Client == nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'post_logout_redirect_uri' parameter requires either the 'client_id' or 'id_token_hint' parameter."))
	}

	client, ok := request.Client.(RPInitiatedLogoutClient)
	if !ok {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The OAuth 2.0 Client does not have any registered post logout redirect URIs."))
	}

	// ASVS v5.0.0-3.7.2: The End-User is only redirected to a URI which is registered for the client, using an exact
	// comparison.
	if !slices.Contains(client.GetPostLogoutRedirectURIs(), raw) {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'post_logout_redirect_uri' parameter does not match any registered post logout redirect URI."))
	}

	var uri *url.URL

	if uri, err = url.Parse(raw); err != nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'post_logout_redirect_uri' parameter is not a valid URI.").WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-1.2.2: A URI scheme which a browser executes is refused.
	if IsExecutableURIScheme(uri.Scheme) {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'post_logout_redirect_uri' parameter uses the '%s' scheme which is not permitted.", uri.Scheme))
	}

	// The OP MUST NOT perform post-logout redirection without an 'id_token_hint' unless it has other means of
	// confirming the legitimacy of the post-logout redirection target.
	//
	// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout
	// ASVS v5.0.0-10.6.2, v5.0.0-3.7.2: The End-User is not redirected without a valid hint, unless
	// AllowPostLogoutRedirectWithoutIDTokenHint is set, which is not the default.
	if request.IDTokenHintClaims == nil && !f.allowPostLogoutRedirectWithoutIDTokenHint(ctx) {
		return nil
	}

	request.PostLogoutRedirectURI = uri

	return nil
}

func (f *Fosite) allowPostLogoutRedirectWithoutIDTokenHint(ctx context.Context) (allow bool) {
	provider, ok := f.Config.(PostLogoutRedirectWithoutIDTokenHintProvider)

	return ok && provider.GetAllowPostLogoutRedirectWithoutIDTokenHint(ctx)
}
