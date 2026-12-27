// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// TokenIntrospector introspects a token and reports its use.
type TokenIntrospector interface {
	// IntrospectToken validates the token and populates the request with the request the token was issued for, returning
	// the use of the token. It returns ErrUnknownRequest when the token is not one the introspector resolves, which leaves
	// it to the next introspector. The tokenUseHint is the token use to try first, and the scopes are those the token is
	// required to have been granted.
	IntrospectToken(ctx context.Context, token string, tokenUseHint TokenUse, request AccessRequester, scopes []string) (tokenUse TokenUse, err error)
}

// AuthorizationCredentialFromRequest returns the scheme and token of the Authorization header, with both empty when the
// header is absent or has no separator. More than one header is 'invalid_request' (RFC 6750 Section 3.1), and one or
// more spaces separate the scheme from the token (RFC 9110 Section 11.4). The caller decides which schemes it permits.
func AuthorizationCredentialFromRequest(r *http.Request) (scheme, token string, err error) {
	// ASVS v5.0.0-15.3.7: More than one authorization header is refused.
	if len(r.Header.Values(consts.HeaderAuthorization)) > 1 {
		return "", "", errorsx.WithStack(ErrInvalidRequest.WithHint("Multiple methods used to include access token."))
	}

	var found bool

	if scheme, token, found = strings.Cut(r.Header.Get(consts.HeaderAuthorization), " "); !found {
		return "", "", nil
	}

	return scheme, strings.TrimLeft(token, " "), nil
}

// AccessTokenFromRequestOption configures AccessTokenFromRequest.
type AccessTokenFromRequestOption func(opts *accessTokenFromRequestOptions)

type accessTokenFromRequestOptions struct {
	query                          bool
	maximum                        int
	disableQueryEncodingValidation bool
	strictQueryEncodingValidation  bool
}

// WithAccessTokenURIQueryParameter permits AccessTokenFromRequest to read the token from the RFC 6750 Section 2.3
// 'access_token' URI query parameter when enabled is true. OAuth 2.1 Section 5.1 requires resource servers to ignore a
// token in the URI query, so this should only be enabled for a resource server that cannot do otherwise.
//
// See: https://www.rfc-editor.org/rfc/rfc6750#section-2.3
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-5.1
func WithAccessTokenURIQueryParameter(enabled bool) AccessTokenFromRequestOption {
	return func(opts *accessTokenFromRequestOptions) {
		opts.query = enabled
	}
}

// WithAccessTokenRequestMaxLength sets the maximum combined length in bytes of the query and the form body of a request
// which AccessTokenFromRequest parses the form of. A value which is not positive selects the default of 16384.
func WithAccessTokenRequestMaxLength(maximum int) AccessTokenFromRequestOption {
	return func(opts *accessTokenFromRequestOptions) {
		opts.maximum = maximum
	}
}

// WithAccessTokenDisableRequestQueryEncodingValidation makes AccessTokenFromRequest accept a request whose query has
// characters which must be percent-encoded when disable is true, see Config.DisableRequestQueryEncodingValidation.
func WithAccessTokenDisableRequestQueryEncodingValidation(disable bool) AccessTokenFromRequestOption {
	return func(opts *accessTokenFromRequestOptions) {
		opts.disableQueryEncodingValidation = disable
	}
}

// WithAccessTokenEnforceStrictRequestQueryEncodingValidation makes AccessTokenFromRequest refuse a request whose query is
// not encoded in the format RFC 6749 requires when enforce is true, see
// Config.EnforceStrictRequestQueryEncodingValidation.
func WithAccessTokenEnforceStrictRequestQueryEncodingValidation(enforce bool) AccessTokenFromRequestOption {
	return func(opts *accessTokenFromRequestOptions) {
		opts.strictQueryEncodingValidation = enforce
	}
}

// AccessTokenFromRequest extracts a bearer access token from an HTTP request: the RFC 6750 Section 2.1 Authorization
// header (Bearer scheme), then the RFC 6750 Section 2.2 'access_token' parameter of a form-encoded body. The URI query
// is ignored per OAuth 2.1 Section 5.1 unless WithAccessTokenURIQueryParameter enables it. Returns the empty string if
// no token can be located.
//
// The form is parsed when the header has no Bearer token. The empty string is also returned when the query and the form
// body are together longer than 16384 bytes, or the maximum of WithAccessTokenRequestMaxLength, and no more of the body
// than that can be read afterwards. It is returned too when the query has a character which must be percent-encoded,
// unless WithAccessTokenDisableRequestQueryEncodingValidation disables that, and for more queries with
// WithAccessTokenEnforceStrictRequestQueryEncodingValidation. None of this applies to a request whose form was parsed
// before.
//
// See: https://www.rfc-editor.org/rfc/rfc6750#section-2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-5.1
func AccessTokenFromRequest(r *http.Request, opts ...AccessTokenFromRequestOption) string {
	auth := r.Header.Get(consts.HeaderAuthorization)
	split := strings.SplitN(auth, " ", 2)

	if len(split) == 2 && strings.EqualFold(split[0], BearerAccessToken) {
		return strings.TrimLeft(split[1], " ")
	}

	options := &accessTokenFromRequestOptions{}

	for _, opt := range opts {
		opt(options)
	}

	// The form of a request which was parsed before was subject to the limit of whatever parsed it.
	if r.PostForm == nil {
		// ASVS v5.0.0-15.2.2: The size of the request is limited before it is parsed.
		if err := ParseRequestForm(r, positiveOr(options.maximum, defaultAccessTokenFromRequestMaxLength), http.StatusBadRequest,
			WithDisableRequestQueryEncodingValidation(options.disableQueryEncodingValidation),
			WithEnforceStrictRequestQueryEncodingValidation(options.strictQueryEncodingValidation),
		); err != nil {
			return ""
		}
	} else if err := r.ParseForm(); err != nil {
		return ""
	}

	// ASVS v5.0.0-14.2.1: An access token in the URI query is only read when the caller enables it, which is not the
	// default.
	if options.query {
		return r.Form.Get(consts.FormParameterAccessToken)
	}

	return r.PostForm.Get(consts.FormParameterAccessToken)
}

// NewDeferredIntrospectionFailure returns an error for a TokenIntrospector to return when a failure of the server kept
// it from deciding whether to resolve the token. The error is ErrUnknownRequest to every check, so the token is left
// to the next TokenIntrospector, and it carries failure, which Fosite.IntrospectToken returns only when no
// TokenIntrospector accepts the token and none rejects it.
func NewDeferredIntrospectionFailure(failure error) error {
	return &deferredIntrospectionFailure{failure: failure}
}

// IntrospectToken validates the provided opaque or structured token against each configured TokenIntrospector. It
// returns the detected token use (access, refresh, etc.), the populated AccessRequester for downstream callers, or
// ErrRequestUnauthorized if no introspector recognizes the token. The tokenUse argument is treated as a hint that
// introspectors may use to short-circuit when the token type is known in advance. When no introspector recognizes the
// token and one of them deferred with NewDeferredIntrospectionFailure, the first such failure is returned in place of
// ErrRequestUnauthorized, as it says nothing about the token.
func (f *Fosite) IntrospectToken(ctx context.Context, token string, tokenUse TokenUse, session Session, scopes ...string) (TokenUse, AccessRequester, error) {
	var (
		found                  = false
		foundTokenUse TokenUse = ""
		failure       error
	)

	ar := NewAccessRequest(session)
	ar.RequestedAt = GetClock(ctx, f.Config).NowUTC()

	for _, validator := range f.Config.GetTokenIntrospectionHandlers(ctx) {
		tu, err := validator.IntrospectToken(ctx, token, tokenUse, ar, scopes)

		switch {
		case err == nil:
			found = true
			foundTokenUse = tu
		case IsOutermostError(err, ErrUnknownRequest):
			if deferred, ok := errors.AsType[*deferredIntrospectionFailure](err); ok && failure == nil {
				failure = deferred.failure
			}
		default:
			return "", nil, errorsx.WithStack(ErrorToRFC6749Error(err))
		}
	}

	// ASVS v5.0.0-16.5.3: A token which no handler recognizes is refused.
	if !found {
		if failure != nil {
			return "", nil, errorsx.WithStack(ErrorToRFC6749Error(failure))
		}

		return "", nil, errorsx.WithStack(ErrRequestUnauthorized.WithHint("Unable to find a suitable validation strategy for the token, thus it is invalid."))
	}

	return foundTokenUse, ar, nil
}

type deferredIntrospectionFailure struct {
	failure error
}

func (e *deferredIntrospectionFailure) Error() string {
	return ErrUnknownRequest.Error()
}

func (e *deferredIntrospectionFailure) Unwrap() error {
	return ErrUnknownRequest
}
