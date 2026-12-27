// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"strings"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// authorizeSSFRequest authenticates a request to an SSF management endpoint with an Access Token. Reads require
// 'ssf.read' or 'ssf.manage' and writes require 'ssf.manage'. The token audience must be the configured audience; the
// request URL is never a fallback.
//
// The token is read only from the Authorization header, using the Bearer scheme, or the DPoP scheme when DPoP is
// enabled (RFC 9449 Section 7.1). An 'access_token' parameter alongside it is 'invalid_request' (RFC 6750 Section 2).
//
// The session passed in must implement DPoPBoundSession and MTLSBoundSession, otherwise a bound token looks unbound and
// its binding is not enforced.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8
// See: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html#section-2.7.2
// See: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html#section-2.7.3
// See: https://www.rfc-editor.org/rfc/rfc9449#section-7.1
func (f *Fosite) authorizeSSFRequest(ctx context.Context, r *http.Request, session Session, write bool) (requester AccessRequester, storage SSFStreamStorage, err error) {
	var (
		config   *SSFConfig
		audience string
	)

	if config = f.getSSFConfig(ctx); config == nil {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured."))
	}

	// ASVS v5.0.0-16.5.3: Errors must fail closed. A request is refused when there is no audience to check the access
	// token against.
	if audience = f.ssfAudience(ctx, config); audience == "" {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured with an audience."))
	}

	var (
		token string
		ar    AccessRequester
	)

	if token, ar, err = f.introspectBearerCredential(ctx, r, session); err != nil {
		return nil, nil, err
	}

	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. Reading and changing a stream need different
	// scopes.
	scopes := []string{consts.ScopeSSFManage}

	if !write {
		scopes = []string{consts.ScopeSSFRead, consts.ScopeSSFManage}
	}

	var client Client

	// ASVS v5.0.0-10.3.1, v5.0.0-10.3.2: An access token must be intended for this service and grant the scope. It must
	// only be sender-constrained when DPoP or mutual TLS is enforced.
	if client, err = ValidateBearerAuthorization(ctx, f.Config, f.Store, r, ar, token, BearerAuthorization{
		Audiences: []string{audience},
		Scopes:    scopes,
	}); err != nil {
		return nil, nil, err
	}

	// The client ID is the only stream ownership boundary (SSF Section 8), so a credential without a client is invalid.
	// ASVS v5.0.0-8.2.2: Access to data must be limited to its owner. A token without a client is refused, as the
	// client owns the stream.
	if client == nil {
		return nil, nil, errorsx.WithStack(ErrInvalidToken.WithHint("The Access Token is missing, malformed, or invalid.").WithDebug("The credential does not identify a client."))
	}

	// A client resolved from a Client ID Metadata Document is not registered, so it never manages streams.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-9.1
	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. A client of a Client ID Metadata Document can
	// not manage streams.
	if jwt.IsClientIDMetadataDocumentClient(client) || jwt.IsClientIDMetadataDocumentClient(ar.GetClient()) {
		return nil, nil, errorsx.WithStack(ErrInvalidToken.WithHint("The Access Token is missing, malformed, or invalid.").WithDebug("The Access Token was issued to a client resolved from a Client ID Metadata Document."))
	}

	var ok bool

	if storage, ok = f.Store.(SSFStreamStorage); !ok {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement SSFStreamStorage."))
	}

	return ar, storage, nil
}

// bearerCredentialFromRequest returns the token of the Authorization header, or empty when it has no Bearer credential
// and, where dpop permits the scheme, no DPoP credential. An 'access_token' parameter is never used as the token (CAEP
// profile Section 2.7.2), and is rejected alongside a token in the header (RFC 6750 Section 2). A form body is not
// parsed here, as these endpoints reject one.
func bearerCredentialFromRequest(r *http.Request, dpop bool) (token string, err error) {
	var scheme, value string

	if scheme, value, err = AuthorizationCredentialFromRequest(r); err != nil {
		return "", err
	}

	if !strings.EqualFold(scheme, BearerAccessToken) && (!dpop || !strings.EqualFold(scheme, DPoPAccessToken)) {
		return "", nil
	}

	// ASVS v5.0.0-15.3.7: Parameter pollution must be prevented. An access token sent in more than one way is refused.
	if value != "" && (r.URL.Query().Get(consts.FormParameterAccessToken) != "" || r.Form.Get(consts.FormParameterAccessToken) != "") {
		return "", errorsx.WithStack(ErrInvalidRequest.WithHint("Multiple methods used to include access token."))
	}

	return value, nil
}
