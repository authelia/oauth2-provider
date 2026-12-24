// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewAccessRequest parses and validates a token endpoint request, authenticating the client.
//
// TODO: Refactor time permitting.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.2.1
func (f *Fosite) NewAccessRequest(ctx context.Context, r *http.Request, session Session) (ar AccessRequester, err error) {
	requester := NewAccessRequest(session)
	requester.RequestedAt = GetClock(ctx, f.Config).NowUTC()
	requester.Lang = i18n.GetLangFromRequest(f.Config.GetMessageCatalog(ctx), r)

	ctx = context.WithValue(ctx, RequestContextKey, r)
	ctx = context.WithValue(ctx, AccessRequestContextKey, requester)
	ctx = context.WithValue(ctx, ClientAttestationContextKey, &ClientAttestationHolder{})

	if r.Method != http.MethodPost {
		return requester, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'POST'.", r.Method))
	} else if err = r.ParseForm(); err != nil {
		return requester, errorsx.WithStack(ErrInvalidRequest.WithHint("Unable to parse HTTP body, make sure to send a properly formatted form request body.").WithWrap(err).WithDebugError(err))
	} else if len(r.PostForm) == 0 {
		return requester, errorsx.WithStack(ErrInvalidRequest.WithHint("The POST body can not be empty."))
	} else if err = ValidateRequestParametersNotRepeated(r.PostForm); err != nil {
		return requester, err
	}

	requester.Form = r.PostForm

	if session == nil {
		return requester, errors.New("Session must not be nil")
	}

	if err = f.setAccessRequestTargets(ctx, requester); err != nil {
		return requester, err
	}

	requester.GrantTypes = splitSpaceDelimited(r.PostForm.Get(consts.FormParameterGrantType))

	if len(requester.GrantTypes) < 1 {
		return requester, errorsx.WithStack(ErrInvalidRequest.WithHint("Request parameter 'grant_type' is missing"))
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	if r.PostForm.Get(consts.FormParameterAuthorizationDetails) != "" && IsAuthorizationDetailsEnabled(ctx, f.Config) && !f.canHandleAuthorizationDetails(ctx, requester) {
		return requester, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter is not supported for grant type '%s'.", strings.Join(requester.GrantTypes, " ")))
	}

	client, method, clientErr := f.AuthenticateClientWithAuthHandler(ctx, r, r.PostForm, f.Config.GetTokenEndpointClientAuthStrategy(ctx))
	if clientErr == nil {
		requester.Client = client
		requester.SetClientAuthenticationMethod(method)
	}

	identified := hasClientCredentials(r, r.PostForm) || len(r.PostForm.Get(consts.FormParameterClientID)) != 0 || hasClientAttestation(ctx, f.Config, r)

	if err = f.setAccessRequestAuthorizationDetails(ctx, requester, clientErr == nil, identified); err != nil {
		return requester, err
	}

	return f.handleAccessRequest(ctx, r, requester, clientErr, identified)
}

// setAccessRequestAuthorizationDetails parses the requested authorization details of a request whose client
// authenticated. The details of any other request are ignored, except those of an anonymous pre-authorized code
// request, which are parsed against the configured types as it has no client to limit them.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func (f *Fosite) setAccessRequestAuthorizationDetails(ctx context.Context, requester *AccessRequest, authenticated, identified bool) (err error) {
	var details AuthorizationDetails

	switch {
	case authenticated:
		details, err = parseRequestedAuthorizationDetails(ctx, f.Config, requester.GetClient(), requester.Form, !f.validatesAuthorizationDetailsTypes(ctx, requester))
	case !identified && f.isAnonymousPreAuthorizedCodeGrant(ctx, requester):
		details, err = parseRequestedAuthorizationDetails(ctx, f.Config, nil, requester.Form, true)
	default:
		return nil
	}

	if err != nil {
		return err
	}

	requester.SetRequestedAuthorizationDetails(details)

	return nil
}

func (f *Fosite) setAccessRequestTargets(ctx context.Context, requester *AccessRequest) (err error) {
	if err = ValidateResourceIndicators(requester.Form); err != nil {
		return err
	}

	requester.SetRequestedScopes(splitSpaceDelimited(requester.Form.Get(consts.FormParameterScope)))

	if err = ValidateRefreshTokenModeScopes(ctx, f.Config, requester.GetRequestedScopes()); err != nil {
		return err
	}

	requester.SetRequestedAudience(GetRequestedAudiences(requester.Form))
	requester.SetRequestedResource(GetRequestedResources(requester.Form))

	return nil
}

func hasClientCredentials(r *http.Request, form url.Values) bool {
	if len(r.Header.Get(consts.HeaderAuthorization)) != 0 {
		return true
	}

	for _, parameter := range []string{consts.FormParameterClientSecret, consts.FormParameterClientAssertion, consts.FormParameterClientAssertionType} {
		if len(form.Get(parameter)) != 0 {
			return true
		}
	}

	return false
}

// isAnonymousPreAuthorizedCodeGrant reports whether the request is for exactly the pre-authorized code grant while the
// Credential Issuer permits it without client authentication.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func (f *Fosite) isAnonymousPreAuthorizedCodeGrant(ctx context.Context, requester AccessRequester) bool {
	if !requester.GetGrantTypes().ExactOne(consts.GrantTypeOAuthPreAuthorizedCode) {
		return false
	}

	provider, ok := f.Config.(CredentialIssuerConfigProvider)
	if !ok {
		return false
	}

	config := provider.GetCredentialIssuerConfig(ctx)

	return config != nil && config.PreAuthorizedCode && config.PreAuthorizedAnonymousAccess
}

func (f *Fosite) validatesAuthorizationDetailsTypes(ctx context.Context, requester AccessRequester) bool {
	for _, handler := range f.Config.GetTokenEndpointHandlers(ctx) {
		if h, ok := handler.(AuthorizationDetailsTypeValidatingHandler); ok && handler.CanHandleTokenEndpointRequest(ctx, requester) && h.ValidatesAuthorizationDetailsTypes(ctx, requester) {
			return true
		}
	}

	return false
}

func (f *Fosite) canHandleAuthorizationDetails(ctx context.Context, requester AccessRequester) bool {
	for _, handler := range f.Config.GetTokenEndpointHandlers(ctx) {
		if h, ok := handler.(AuthorizationDetailsTokenEndpointHandler); ok && handler.CanHandleTokenEndpointRequest(ctx, requester) && h.CanHandleAuthorizationDetails(ctx, requester) {
			return true
		}
	}

	return false
}
