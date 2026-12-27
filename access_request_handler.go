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
// See: https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.2.1
func (f *Fosite) NewAccessRequest(ctx context.Context, r *http.Request, session Session) (ar AccessRequester, err error) {
	requester := NewAccessRequest(session)
	requester.RequestedAt = GetClock(ctx, f.Config).NowUTC()
	requester.Lang = i18n.GetLangFromRequest(f.Config.GetMessageCatalog(ctx), r)

	ctx = context.WithValue(ctx, RequestContextKey, r)
	ctx = context.WithValue(ctx, AccessRequestContextKey, requester)
	ctx = context.WithValue(ctx, ClientAttestationContextKey, &ClientAttestationHolder{})

	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: The token endpoint accepts only the POST method.
	if r.Method != http.MethodPost {
		return requester, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'POST'.", r.Method))
	} else if err = f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, AccessRequestMaxLengthProvider.GetAccessRequestMaxLength, defaultAccessRequestMaxLength), http.StatusBadRequest); err != nil {
		// ASVS v5.0.0-15.2.2: The size of the request is limited before it is parsed.
		return requester, err
	} else if len(r.PostForm) == 0 {
		return requester, errorsx.WithStack(ErrInvalidRequest.WithHint("The POST body can not be empty."))
	} else if err = ValidateRequestParametersNotRepeated(r.PostForm); err != nil {
		// ASVS v5.0.0-15.3.7: A repeated parameter is refused as its value would be ambiguous.
		return requester, err
	}

	// ASVS v5.0.0-14.2.1, v5.0.0-15.3.7: Parameters are taken only from the body, so credentials in the URL are never
	// used and the query can not override the body.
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
	// ASVS v5.0.0-2.2.1: Authorization details are refused for a grant type which does not process them rather than
	// being ignored.
	if r.PostForm.Get(consts.FormParameterAuthorizationDetails) != "" && IsAuthorizationDetailsEnabled(ctx, f.Config) && !f.canHandleAuthorizationDetails(ctx, requester) {
		return requester, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter is not supported for grant type '%s'.", strings.Join(requester.GrantTypes, " ")))
	}

	// ASVS v5.0.0-10.4.10: The client is authenticated with its registered method before the grant is processed.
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
	// ASVS v5.0.0-2.2.1: Each resource indicator must be an absolute URI without a fragment.
	if err = ValidateResourceIndicators(requester.Form); err != nil {
		return err
	}

	requester.SetRequestedScopes(splitSpaceDelimited(requester.Form.Get(consts.FormParameterScope)))

	// ASVS v5.0.0-2.2.3: The combination of the online and offline access scopes must be consistent.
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
