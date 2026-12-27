// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/text/language"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewIntrospectionRequest initiates token introspection.
//
// See: https://datatracker.ietf.org/doc/html/rfc7662#section-2.1
//
//nolint:gocyclo
func (f *Fosite) NewIntrospectionRequest(ctx context.Context, r *http.Request, session Session) (responder IntrospectionResponder, err error) {
	ctx = context.WithValue(ctx, RequestContextKey, r)

	// ASVS v5.0.0-4.1.4: The introspection endpoint accepts only the POST method.
	if r.Method != http.MethodPost {
		return &IntrospectionResponse{Active: false}, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s' but expected 'POST'.", r.Method))
	} else if err := f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, IntrospectionRequestMaxLengthProvider.GetIntrospectionRequestMaxLength, defaultIntrospectionRequestMaxLength), http.StatusBadRequest); err != nil {
		// ASVS v5.0.0-15.2.2: The size of the request is limited before it is parsed.
		return &IntrospectionResponse{Active: false}, err
	} else if len(r.PostForm) == 0 {
		return &IntrospectionResponse{Active: false}, errorsx.WithStack(ErrInvalidRequest.WithHint("The POST body can not be empty."))
	} else if err = ValidateRequestParametersNotRepeated(r.PostForm); err != nil {
		// ASVS v5.0.0-15.3.7: A repeated parameter is refused as its value would be ambiguous.
		return &IntrospectionResponse{Active: false}, err
	}

	token := r.PostForm.Get(consts.FormParameterToken)
	tokenTypeHint := r.PostForm.Get(consts.FormParameterTokenTypeHint)

	var (
		client Client
		bearer bool
	)

	// ASVS v5.0.0-10.4.10: The caller must authenticate with client credentials or an access token.
	if client, bearer, err = f.handleNewIntrospectionRequestClientAuthentication(ctx, r, session, token); err != nil {
		return &IntrospectionResponse{Active: false}, err
	}

	// FAPI 2.0 Message Signing Section 6.2: only a resource server may call the introspection endpoint.
	// ASVS v5.0.0-8.2.1: Only a client which is permitted to introspect tokens is accepted when
	// EnforceIntrospectionPermission is set, which is not the default.
	if f.enforcesIntrospectionPermission(ctx) && !isIntrospectionPermitted(client) {
		// RFC 9110 Section 15.5.4: a caller whose valid client credentials are insufficient is answered with 403.
		rfc := ErrAccessDenied

		// RFC 7662 Section 2.3: a bearer token which "does not contain sufficient privileges" is answered as described
		// in RFC 6750 Section 3.
		if bearer {
			rfc = ErrInvalidToken
		}

		return &IntrospectionResponse{Active: false}, errorsx.WithStack(rfc.WithHint("The client is not permitted to call the introspection endpoint.").WithDebugf("The client with id '%s' is not registered as permitted to introspect tokens.", clientID(client)))
	}

	// RFC 7662 Section 2.1 makes 'token' REQUIRED, and RFC 6749 Section 3.1 treats an empty value as omitted. A request
	// without it is not "a properly formed and authorized query" (RFC 7662 Section 2.3), so it is answered with the
	// RFC 6749 Section 5.2 'invalid_request' error rather than an inactive introspection response.
	if token == "" {
		return &IntrospectionResponse{Active: false}, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'token' parameter is required."))
	}

	jwtRequested := acceptsIntrospectionJWT(r)

	use, ar, err := f.IntrospectToken(ctx, token, TokenUse(tokenTypeHint), session, splitSpaceDelimited(r.PostForm.Get(consts.FormParameterScope))...)
	if err != nil {
		// A failure of the server says nothing about the token, so it is not answered as an inactive token.
		if failure, ok := IntrospectionServerFailure(err); ok {
			return &IntrospectionResponse{Client: client, Active: false, JWTRequested: jwtRequested}, errorsx.WithStack(failure)
		}

		inactive := &IntrospectionResponse{Client: client, Active: false, JWTRequested: jwtRequested}

		return inactive, errorsx.WithStack(&inactiveIntrospectionError{responder: inactive, error: ErrInactiveToken.WithHint("An introspection strategy indicated that the token is inactive.").WithWrap(err).WithDebugError(err)})
	}

	// RFC 7662 Sections 2.3 and 4: a client learns only about the tokens issued to it, and a resource server only about
	// those it is an audience of.
	// ASVS v5.0.0-8.2.2: A token which the client may not see is answered as inactive.
	if !isIntrospectionTokenVisible(client, ar) {
		inactive := &IntrospectionResponse{Client: client, Active: false, JWTRequested: jwtRequested}

		return inactive, errorsx.WithStack(&inactiveIntrospectionError{responder: inactive, error: ErrInactiveToken.WithHint("The token was neither issued to nor intended for the client making the introspection request.")})
	}

	// ASVS v5.0.0-10.3.5, v5.0.0-16.5.3: A token bound to a method which is now disabled is inactive, so it is not
	// accepted as a bearer token.
	if method := disabledBinding(ctx, f.Config, ar.GetSession()); method != nil {
		inactive := &IntrospectionResponse{Client: client, Active: false, JWTRequested: jwtRequested}

		return inactive, errorsx.WithStack(&inactiveIntrospectionError{responder: inactive, error: ErrInactiveToken.WithHintf("The token is bound to %s but %s is not enabled.", method.binding, method.method)})
	}

	accessTokenType := ""

	if use == AccessToken {
		// RFC 9449 Section 6.2: 'token_type' is DPoP for a DPoP-bound token. It is derived from the same session
		// ApplyConfirmation reads for 'cnf' (see WriteIntrospectionResponse) and gated on DPoP being enabled, so the
		// two agree. A certificate-bound token remains 'bearer'.
		accessTokenType = BearerAccessToken

		if bound, ok := ar.GetSession().(DPoPBoundSession); ok && bound.GetDPoPJWKThumbprint() != "" && f.Config.GetDPoPEnabled(ctx) {
			accessTokenType = DPoPAccessToken
		}
	}

	return &IntrospectionResponse{
		Client:          client,
		Active:          true,
		AccessRequester: ar,
		TokenUse:        use,
		AccessTokenType: accessTokenType,
		JWTRequested:    jwtRequested,
	}, nil
}

func (f *Fosite) enforcesIntrospectionPermission(ctx context.Context) bool {
	return f.Config.GetEnforceIntrospectionPermission(ctx)
}

func isIntrospectionPermitted(client Client) bool {
	c, ok := client.(IntrospectionClient)

	return ok && c.GetIntrospectionPermitted()
}

func isIntrospectionTokenVisible(client Client, token Requester) bool {
	c, ok := client.(IntrospectionClient)
	if !ok {
		// DEFAULT MISS ASVS v5.0.0-8.2.2: Access to data must require an explicit permission. A client which does not
		// implement IntrospectionClient, as the clients of this library do not, can introspect the tokens of every
		// client.
		return true
	}

	if !c.GetIntrospectionPermitted() {
		owner := token.GetClient()

		return owner != nil && owner.GetID() != "" && owner.GetID() == c.GetID()
	}

	served := c.GetIntrospectionAudience()
	if served == nil {
		served = []string{c.GetID()}
	}

	// ASVS v5.0.0-8.2.2, v5.0.0-10.3.1: A resource server only sees the tokens which are intended for it.
	return slices.ContainsFunc(JoinGrantedAudienceAndResource(token.GetGrantedAudience(), token.GetGrantedResource()), func(value string) bool { return slices.Contains(served, value) })
}

// IntrospectionServerFailure reports whether an error returned by IntrospectToken is a failure of the server or a
// rate limit rather than a rejection of the token, which says nothing about the token, so it is answered as the error
// rather than as an inactive token or an invalid credential. Only an RFC6749Error with a status below 500, other than
// 429, rejects the token. An RFC6749Error with a status of 500 or more, or of 429, is returned as it is, unless it has
// no error name of its own, being empty or the name ErrorToRFC6749Error gives an error which is not an RFC6749Error,
// and then ErrServerError wrapping it is returned, as it is for any other error. The outermost RFC6749Error decides.
//
// See: https://www.rfc-editor.org/rfc/rfc7662#section-2.2
// See: https://www.rfc-editor.org/rfc/rfc6750#section-3.1
func IntrospectionServerFailure(err error) (failure error, ok bool) {
	if err == nil {
		return nil, false
	}

	rfc, found := AsRFC6749Error(err)
	if !found {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err)), true
	}

	if code := rfc.StatusCode(); code < http.StatusInternalServerError && code != http.StatusTooManyRequests {
		return nil, false
	}

	if rfc.ErrorField == "" || rfc.ErrorField == errUnknownErrorName {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err)), true
	}

	return err, true
}

func clientID(client Client) string {
	if client == nil {
		return ""
	}

	return client.GetID()
}

type inactiveIntrospectionError struct {
	error

	responder IntrospectionResponder
}

func (e *inactiveIntrospectionError) Unwrap() error {
	return e.error
}

func acceptsIntrospectionJWT(r *http.Request) bool {
	for _, header := range r.Header.Values(consts.HeaderAccept) {
		for value := range strings.SplitSeq(header, ",") {
			mediaType, parameters, err := mime.ParseMediaType(value)
			if err == nil && mediaType == "application/"+consts.JSONWebTokenTypeTokenIntrospection && !isZeroQuality(parameters["q"]) {
				return true
			}
		}
	}

	return false
}

func isZeroQuality(value string) bool {
	quality, err := strconv.ParseFloat(value, 64)

	return err == nil && quality == 0
}

// handleNewIntrospectionRequestClientAuthentication authenticates the caller, by the bearer credential in the
// Authorization header when one is present and by client authentication otherwise. Client authentication is never
// attempted once a credential is found, and a request presenting none is rejected when
// GetIntrospectionEndpointClientAuthDisabled is set. A token presented using the DPoP scheme while DPoP is disabled is
// not a credential.
//
// The binding, scope and audience checks of ValidateBearerAuthorization apply to the credential in the Authorization
// header only, never to the token being introspected.
//
// See: https://www.rfc-editor.org/rfc/rfc7662#section-2.1
// See: https://www.rfc-editor.org/rfc/rfc9449#section-6.2
func (f *Fosite) handleNewIntrospectionRequestClientAuthentication(ctx context.Context, r *http.Request, session Session, token string) (client Client, bearer bool, err error) {
	var clientToken, method string

	if clientToken, method, err = f.accessTokenCredentialFromRequest(ctx, r); err != nil {
		return nil, false, err
	}

	if clientToken != "" {
		if types := f.Config.GetIntrospectionEndpointAuthMethods(ctx); len(types) != 0 {
			// RFC 7662 Section 2.3: a bearer token which is "otherwise invalid for this request" is answered as
			// described in RFC 6750 Section 3.
			//
			// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
			if !slices.Contains(types, method) {
				return nil, true, errorsx.WithStack(ErrInvalidToken.WithHint(fmt.Sprintf("The introspection endpoint does not permit authentication using the access token type '%s'.", method)))
			}
		}

		// ASVS v5.0.0-10.4.10: A token can not authorize its own introspection.
		if token == clientToken {
			return nil, true, errorsx.WithStack(ErrInvalidToken.WithHint("Bearer and introspection token are identical."))
		}

		var (
			ar  AccessRequester
			use TokenUse
		)

		// Both failures below report the same code and hint. RFC 6750 Section 3.1 defines 'invalid_token' as
		// covering "expired, revoked, malformed, or invalid for other reasons", so an unresolvable credential and
		// one of the wrong kind stay indistinguishable on the wire; the distinction goes in the debug field, which
		// only a deployment that opts in surfaces.
		// ASVS v5.0.0-9.1.1: The access token of the caller is validated before any of its content is used.
		use, ar, err = f.IntrospectToken(ctx, clientToken, AccessToken, session.Clone())

		if failure, ok := IntrospectionServerFailure(err); ok {
			return nil, true, failure
		}

		switch {
		case err != nil:
			return nil, true, errorsx.WithStack(ErrInvalidToken.WithHint("HTTP Authorization header missing, malformed, or credentials used are invalid.").WithWrap(err).WithDebugError(err))
		// ASVS v5.0.0-9.2.2: Only an access token authorizes the caller.
		case use != "" && use != AccessToken:
			return nil, true, errorsx.WithStack(ErrInvalidToken.WithHint("HTTP Authorization header missing, malformed, or credentials used are invalid.").WithDebugf("The HTTP Authorization header did not provide a token of type 'access_token', got type '%s'.", use))
		}

		urls := f.Config.GetEndpointURLs(ctx)

		// The audience falls back from the configured list to the introspection endpoint URL and its mutual TLS alias,
		// then to RequestURL. GetIssuer is the 'iss' claim of JWT introspection responses, not this endpoint's URL. The
		// permission check applies to the returned registration, which a credential issued without client
		// authentication does not have.
		// ASVS v5.0.0-10.3.1, v5.0.0-10.3.2: The access token of the caller must have the required scope and be
		// intended for this endpoint.
		if client, err = ValidateBearerAuthorization(ctx, f.Config, f.Store, r, ar, clientToken, BearerAuthorization{
			Audiences: f.Config.GetAllowedIntrospectionAudiences(ctx),
			Endpoints: urls.URLs(EndpointIntrospection),
			Scopes:    f.Config.GetAllowedIntrospectionScopes(ctx),
		}); err != nil {
			return nil, true, err
		}

		return client, true, nil
	} else if f.Config.GetIntrospectionEndpointClientAuthDisabled(ctx) {
		// ASVS v5.0.0-10.4.10: The request is refused when client authentication is disabled and there is no access
		// token.
		// ErrInvalidToken rather than ErrRequestUnauthorized, so that WriteIntrospectionError answers with the RFC 6750
		// Section 3 'WWW-Authenticate' challenge.
		return nil, false, errorsx.WithStack(ErrInvalidToken.WithHint("The request did not include an Access Token to authorize the call, and client authentication is disabled at this endpoint."))
	} else if client, _, err = f.AuthenticateClientWithAuthHandler(ctx, r, r.PostForm, f.Config.GetIntrospectionEndpointClientAuthStrategy(ctx)); err != nil {
		return nil, false, f.clientAuthenticationEndpointError(ctx, r, err)
	}

	return client, false, nil
}

func (f *Fosite) accessTokenCredentialFromRequest(ctx context.Context, r *http.Request) (token, method string, err error) {
	return introspectionCredentialFromRequest(r, f.accessTokenURIQueryParameterEnabled(ctx), f.Config.GetDPoPEnabled(ctx))
}

func (f *Fosite) accessTokenURIQueryParameterEnabled(ctx context.Context) bool {
	// ASVS v5.0.0-14.2.1: An access token in the URI query is only accepted when AccessTokenURIQueryParameterEnabled is
	// set, which is not the default, and never under a security profile.
	return f.Config.GetAccessTokenURIQueryParameterEnabled(ctx) && !IsSecurityProfileHeld(ctx, f.Config)
}

// introspectionCredentialFromRequest extracts the access token presented to authenticate a request to the introspection
// endpoint, accepting the RFC 9449 DPoP scheme in addition to the schemes AccessTokenFromRequest understands when dpop
// is set. Otherwise a DPoP scheme header is not a token transport, and is treated as any other unrecognized scheme. The
// proof is checked by ValidateBearerAuthorization.
//
// The method is the authentication scheme which carried the token: DPoP for the DPoP scheme, and Bearer for the Bearer
// scheme and the 'access_token' parameter. It is empty when no token was presented.
//
// See: https://www.rfc-editor.org/rfc/rfc6750#section-2
// See: https://www.rfc-editor.org/rfc/rfc9449#section-7.1
func introspectionCredentialFromRequest(r *http.Request, query, dpop bool) (token, method string, err error) {
	var scheme, value string

	// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.1
	// ASVS v5.0.0-15.3.7: A repeated access token parameter is refused.
	if len(r.Form[consts.FormParameterAccessToken]) > 1 {
		return "", "", errorsx.WithStack(ErrInvalidRequest.WithHint("The 'access_token' parameter was included more than once."))
	}

	if scheme, value, err = AuthorizationCredentialFromRequest(r); err != nil {
		return "", "", err
	}

	// RFC 6750 Section 2 and Section 3.1: a token in both the header and the 'access_token' parameter is
	// 'invalid_request'. A 'Basic' header is client authentication rather than a token transport, so it may accompany
	// the parameter. The parameter is read off r.Form, which carries the URI query alongside the form body, so a token in
	// the URI query is rejected alongside one in the header even when it would otherwise be ignored.
	// ASVS v5.0.0-15.3.7: An access token in more than one place is refused.
	if len(value) != 0 && (strings.EqualFold(scheme, BearerAccessToken) || dpop && strings.EqualFold(scheme, DPoPAccessToken)) && r.Form.Get(consts.FormParameterAccessToken) != "" {
		return "", "", errorsx.WithStack(ErrInvalidRequest.WithHint("Multiple methods used to include access token."))
	}

	if dpop && strings.EqualFold(scheme, DPoPAccessToken) {
		if value == "" {
			return "", "", nil
		}

		return value, consts.AuthSchemeDPoP, nil
	}

	if token = AccessTokenFromRequest(r, WithAccessTokenURIQueryParameter(query)); token == "" {
		return "", "", nil
	}

	return token, consts.AuthSchemeBearer, nil
}

// IntrospectionResponse is the result of introspecting a token.
type IntrospectionResponse struct {
	Client          Client          `json:"-"`
	Active          bool            `json:"active"`
	AccessRequester AccessRequester `json:"extra"`
	TokenUse        TokenUse        `json:"token_use,omitempty"`
	AccessTokenType string          `json:"token_type,omitempty"`
	Lang            language.Tag    `json:"-"`

	// JWTRequested records that the caller asked for a JWT response with the 'Accept' header.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9701#section-4
	JWTRequested bool `json:"-"`
}

// IsJWTRequested returns whether the caller asked for a JWT response with the 'Accept' header.
func (r *IntrospectionResponse) IsJWTRequested() bool {
	return r.JWTRequested
}

// IsActive returns whether the introspected token is currently active per RFC 7662 Section 2.2.
func (r *IntrospectionResponse) IsActive() bool {
	return r.Active
}

// GetClient returns the client related to the introspected token.
func (r *IntrospectionResponse) GetClient() Client {
	return r.Client
}

// GetAccessRequester returns the AccessRequester reconstituted from the introspected token, including its session,
// client, scopes, and audience.
func (r *IntrospectionResponse) GetAccessRequester() AccessRequester {
	return r.AccessRequester
}

// GetTokenUse returns the kind of token that was introspected (access, refresh, etc.).
func (r *IntrospectionResponse) GetTokenUse() TokenUse {
	return r.TokenUse
}

// GetAccessTokenType returns the token_type value of the introspected token, where applicable.
func (r *IntrospectionResponse) GetAccessTokenType() string {
	return r.AccessTokenType
}

// ToMap returns the RFC 7662 introspection response as a map alongside the token's audience. When the token is inactive
// or the receiver is nil, only the 'active' claim is populated.
func (r *IntrospectionResponse) ToMap() (audience []string, introspection map[string]any) {
	introspection = map[string]any{
		consts.ClaimActive: false,
	}

	if r == nil {
		return nil, introspection
	}

	if r.IsActive() {
		introspection[consts.ClaimActive] = true

		ar := r.GetAccessRequester()

		if ar == nil {
			return
		}

		var (
			ok  bool
			aud Arguments
		)

		if client := ar.GetClient(); client != nil {
			if id := client.GetID(); id != "" {
				introspection[consts.ClaimClientIdentifier] = id
			}
		}

		if scope := ar.GetGrantedScopes(); len(scope) > 0 {
			introspection[consts.ClaimScope] = strings.Join(scope, " ")
		}

		if _, ok = introspection[consts.ClaimIssuedAt]; !ok {
			if rat := ar.GetRequestedAt(); !rat.IsZero() {
				introspection[consts.ClaimIssuedAt] = rat.Unix()
			}
		}

		if aud = JoinGrantedAudienceAndResource(ar.GetGrantedAudience(), ar.GetGrantedResource()); len(aud) > 0 {
			introspection[consts.ClaimAudience] = []string(aud)
		}
	}

	if r.GetClient() == nil {
		return nil, introspection
	}

	return []string{r.GetClient().GetID()}, introspection
}
