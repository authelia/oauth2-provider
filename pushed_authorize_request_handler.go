// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewPushedAuthorizeRequest validates the request and produces an AuthorizeRequester object that can be stored.
//
// A public client does not authenticate and the rate of requests is not limited. The application MUST limit it before
// calling this method, as the sender could otherwise fill the storage. See the Security Considerations of the package.
//
// A client registered through OpenID Federation automatic registration must authenticate with private_key_jwt or
// self_signed_tls_client_auth, or send no client credentials and a Request Object which one of its keys signed,
// otherwise the error is ErrInvalidClient. A request without client credentials has the 'client_id' and 'request'
// parameters alone, otherwise the error is ErrInvalidRequest, and is not accepted from a client held to a FAPI 1.0
// or FAPI 2.0 profile. The Request Object stands in for client authentication, so the ClientAuthenticationStrategy is
// not called for it, see Section 12.1.1.2. Its Request Object, when it provides one, is used up when the request is
// returned, also when NewPushedAuthorizeResponse then fails. The request must be stored with its complete request
// form: without it, the request_uri of such a client is ErrInvalidRequestURI.
//
// The error for a client which OpenID Federation does not establish trust in is ErrInvalidTrustChain,
// ErrInvalidTrustAnchor or ErrInvalidMetadata. Every other endpoint which authenticates the client answers
// ErrInvalidClient for it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.3
//
//nolint:gocyclo
func (f *Fosite) NewPushedAuthorizeRequest(ctx context.Context, r *http.Request) (requester AuthorizeRequester, err error) {
	request := NewAuthorizeRequest()
	request.RequestedAt = GetClock(ctx, f.Config).NowUTC()
	request.Lang = i18n.GetLangFromRequest(f.Config.GetMessageCatalog(ctx), r)

	// ASVS v5.0.0-4.1.4: only supported HTTP methods may be used; anything but POST is refused.
	if r.Method != http.MethodPost {
		return request, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'POST'.", r.Method))
	}

	// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; the query and body of a pushed authorization
	// request are limited, by default to 64 KiB.
	if err = f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, PushedAuthorizeRequestMaxLengthProvider.GetPushedAuthorizeRequestMaxLength, defaultPushedAuthorizeRequestMaxLength), http.StatusRequestEntityTooLarge); err != nil {
		return request, err
	}

	// ASVS v5.0.0-15.3.7: defend against parameter pollution; a repeated single-valued parameter is refused.
	if err = ValidateRequestParametersNotRepeated(r.Form); err != nil {
		return request, err
	}

	// ASVS v5.0.0-14.2.7: sensitive data must not be retained when unnecessary; client credentials are removed from the
	// form of the request that is stored.
	request.Form = withoutClientCredentials(r.Form)
	request.State = request.Form.Get(consts.FormParameterState)

	strategy := &AudienceEndpointClientAuthStrategy{EndpointClientAuthStrategy: f.Config.GetTokenEndpointClientAuthStrategy(ctx), AudienceEndpoint: EndpointPushedAuthorizationRequest}

	var (
		client Client
		method string
		proved bool
	)

	if client, proved, err = f.openIDFederationRequestObjectPushClient(ctx, r, strategy); err != nil {
		return request, err
	}

	// Authenticate the client in the same way as at the token endpoint (Section 2.3 of [RFC6749]).
	if !proved {
		// ASVS v5.0.0-10.4.10: a confidential client must be authenticated for pushed authorization requests;
		// authentication is as at the token endpoint.
		if client, method, err = f.AuthenticateClientWithAuthHandler(openIDFederationTrustChainHint(ctx, f.Config, r.Form), r, r.PostForm, strategy); err != nil {
			if failure, ok := openIDFederationTrustFailure(ctx, f.Config, err); ok {
				return request, failure
			}

			return request, f.clientAuthenticationEndpointError(ctx, r, err)
		}
	}

	// RFC 9126 Section 2.1: the request is processed for the authenticated client, so a 'client_id' naming any other
	// client is rejected rather than resolved.
	// ASVS v5.0.0-10.4.10: a client must be authenticated for backchannel requests; the client_id must name the client
	// that authenticated.
	if id := r.Form.Get(consts.FormParameterClientID); len(id) != 0 && id != client.GetID() {
		return request, withClientAuthenticationChallenge(r, errorsx.WithStack(ErrInvalidClient.
			WithHint("The 'client_id' parameter does not identify the authenticated client.").
			WithDebugf("The 'client_id' parameter has the value '%s' but the client authenticated as '%s'.", id, client.GetID())), f.Config.GetClientAuthenticationRealm(ctx))
	}

	request.Client = client

	// ASVS v5.0.0-14.2.7: sensitive data must not be retained when unnecessary; client credentials are removed before
	// the request is processed and stored.
	r.Form = withoutClientCredentials(r.Form)

	// Reject the request if the "request_uri" authorization request parameter is provided.
	if r.Form.Get(consts.FormParameterRequestURI) != "" {
		return request, errorsx.WithStack(ErrInvalidRequest.WithHint("The request must not contain 'request_uri'."))
	}

	// For private_key_jwt or basic auth client authentication, "client_id" may not be inside the form.
	// However this is required by NewAuthorizeRequest implementation.
	if len(r.Form.Get(consts.ClaimClientIdentifier)) == 0 {
		r.Form.Set(consts.ClaimClientIdentifier, client.GetID())
	}

	var frequest *AuthorizeRequest

	// Validate as if this is a new authorize request.
	if frequest, err = f.newAuthorizeRequest(ctx, r, client); err != nil {
		return frequest, err
	}

	if err = checkOpenIDFederationPushedAuthorizeRequest(client, frequest.GetClient(), frequest.GetRequestForm()); err != nil {
		return frequest, withClientAuthenticationChallenge(r, err, f.Config.GetClientAuthenticationRealm(ctx))
	}

	// The client of a registration which replaced the one found is held to the same rules as the one found was.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	// ASVS v5.0.0-10.4.10: a client must be authenticated for backchannel requests; a registration that replaced the
	// one found must also permit a request object as the authentication.
	if proved && !f.isOpenIDFederationRequestObjectPushClient(ctx, r, frequest.GetClient(), strategy) {
		return frequest, withClientAuthenticationChallenge(r, errorsx.WithStack(ErrInvalidClient.WithHint(hintOpenIDFederationClientAuthMethod).WithDebugf("The OAuth 2.0 client with id '%s' did not authenticate, which its registration requires of a pushed authorization request.", client.GetID())), f.Config.GetClientAuthenticationRealm(ctx))
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	if !proved && frequest.clientReplaced {
		// ASVS v5.0.0-10.4.10: a client must be authenticated for backchannel requests; the method used must also be
		// permitted by the registration that replaced the one found.
		if err = f.checkReplacedClientAuthMethod(ctx, frequest.GetClient(), method, strategy); err != nil {
			return frequest, withClientAuthenticationChallenge(r, err, f.Config.GetClientAuthenticationRealm(ctx))
		}
	}

	// A defense which can not be reached: the Request Object of such a client is always validated and recorded.
	// ASVS v5.0.0-16.5.3: fail securely; an unauthenticated request without a proved request object is refused even
	// though earlier checks prevent it.
	if proved && !frequest.GetRequestForm().Has(openIDFederationRequestObjectParameter) {
		return frequest, errorsx.WithStack(ErrServerError.WithDebugf("The pushed authorization request of the OAuth 2.0 client with id '%s', which did not authenticate, does not have the record of its request object.", client.GetID()))
	}

	// FAPI 2.0 Security Profile Section 5.3.2.2. The form includes parameters from a Request Object, and is checked
	// rather than the resolved redirect URI because a client with a single registered redirect URI may omit it.
	if f.RequireRedirectURIPushedAuthorizationRequest(ctx, frequest.GetClient()) && frequest.GetRequestForm().Get(consts.FormParameterRedirectURI) == "" {
		return frequest, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'redirect_uri' parameter is required for Pushed Authorization Requests."))
	}

	if frequest.GetRequestedScopes().Has(consts.ScopeOpenID) && frequest.GetRequestForm().Get(consts.FormParameterRedirectURI) == "" {
		return frequest, errorsx.WithStack(ErrInvalidRequest.WithHint("Query parameter 'redirect_uri' is required when performing an OpenID Connect flow."))
	}

	// A party which holds an unused Request Object can push it with its own proof and only make the login fail: the
	// token endpoint authenticates the client.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9449#section-10.1
	if err = f.handlePushedAuthorizeRequestDPoP(ctx, r, frequest); err != nil {
		return frequest, err
	}

	// RFC 9126 Section 2.1: the pushed request is validated as an authorization request would be, except for the steps
	// which need the user's session.
	if err = f.validateAuthorizeRequest(ctx, frequest); err != nil {
		return frequest, err
	}

	// A request which is refused does not use up its Request Object.
	if err = f.completeOpenIDFederationPushedAuthorizeRequest(ctx, frequest); err != nil {
		return frequest, err
	}

	return frequest, nil
}

// RequireRedirectURIPushedAuthorizationRequest determines if the 'redirect_uri' parameter is required in a Pushed
// Authorization Request. It is required when either the provider-wide option or the client's own policy is set.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
func (f *Fosite) RequireRedirectURIPushedAuthorizationRequest(ctx context.Context, client Client) (require bool) {
	if f.Config.GetRequireRedirectURIPushedAuthorizationRequests(ctx) || IsFAPI2SecurityProfileClient(client) {
		return true
	}

	parc, ok := client.(PushedAuthorizationRequestRedirectURIClient)

	return ok && parc.GetRequireRedirectURIPushedAuthorizationRequests()
}

// handlePushedAuthorizeRequestDPoP implements RFC 9449 Section 10.1 at the pushed authorization request endpoint: a
// presented DPoP proof is validated and its public key thumbprint written to the pushed request form as 'dpop_jkt'.
// It runs here because NewPushedAuthorizeResponse, where the endpoint handlers run, is not given the HTTP request.
func (f *Fosite) handlePushedAuthorizeRequestDPoP(ctx context.Context, r *http.Request, request AuthorizeRequester) (err error) {
	if !f.Config.GetDPoPEnabled(ctx) {
		return nil
	}

	// Validated here as well as at the authorization endpoint so a malformed value is reported against the request
	// that supplied it, rather than surfacing later as a redirect borne error against the redeemed 'request_uri'.
	// ASVS v5.0.0-2.2.1: input must match its expected structure; dpop_jkt must be a base64url-encoded SHA-256
	// thumbprint.
	if jkt := request.GetRequestForm().Get(consts.FormParameterDPoPJKT); jkt != "" && !IsValidDPoPJWKThumbprint(jkt) {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'dpop_jkt' parameter must be the base64url encoded SHA-256 JWK Thumbprint of the DPoP proof-of-possession public key, which is %d characters long.", DPoPJWKThumbprintLength))
	}

	// RFC 9449 Section 4.3 step 1.
	// ASVS v5.0.0-15.3.7: defend against parameter pollution; more than one DPoP header is refused.
	if len(r.Header.Values(consts.HeaderDPoP)) > 1 {
		return errorsx.WithStack(ErrInvalidDPoPProof.WithHint("The request contains more than one DPoP proof but only one is allowed."))
	}

	proof := r.Header.Get(consts.HeaderDPoP)
	if proof == "" {
		// A bare 'dpop_jkt' without a proof is legitimate; it is carried through to the authorization request as sent.
		return nil
	}

	strategy := f.Config.GetDPoPStrategy(ctx)
	// ASVS v5.0.0-16.5.3: fail securely; a DPoP proof that cannot be validated is refused rather than ignored.
	if strategy == nil {
		return errorsx.WithStack(ErrServerError.WithHint("The request contains a DPoP proof but the DPoP strategy needed to verify it is not configured."))
	}

	var parsed *DPoPProof

	urls := f.Config.GetEndpointURLs(ctx)

	// ASVS v5.0.0-10.4.14: access tokens must be sender-constrained; the DPoP proof is validated before the
	// authorization code is bound to its key.
	if parsed, err = strategy.ValidateDPoPProof(NewDPoPProofClientContext(ctx, request.GetClient()), r.Method, RequestURL(r), proof, f.Config.GetDPoPNonceRequired(ctx), urls.URLs(EndpointPushedAuthorizationRequest)...); err != nil {
		return err
	}

	// RFC 9449 Section 10.1: when both are supplied the request MUST be rejected unless they agree, otherwise the
	// authorization code would be bound to a key the client did not prove possession of.
	// ASVS v5.0.0-10.4.14: access tokens must be sender-constrained; the key named by dpop_jkt must be the one the
	// proof was made with.
	if jkt := request.GetRequestForm().Get(consts.FormParameterDPoPJKT); jkt != "" && jkt != parsed.Thumbprint {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'dpop_jkt' parameter does not match the thumbprint of the public key in the DPoP proof."))
	}

	request.GetRequestForm().Set(consts.FormParameterDPoPJKT, parsed.Thumbprint)

	return nil
}
