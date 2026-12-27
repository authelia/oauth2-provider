// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"html/template"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CheckSessionIFrameData is the data DefaultCheckSessionIFrameTemplate is rendered with.
type CheckSessionIFrameData struct {
	// UserAgentStateCookieName is the name of the cookie holding the OP User Agent state returned by the
	// SessionStateStrategy. The cookie value is used as is. The cookie must be readable from JavaScript and sent in a
	// third-party context, so it must not be HttpOnly and must be SameSite=None and Secure. It must always be present
	// once a 'session_state' value has been issued: change its value when the state changes rather than delete it.
	UserAgentStateCookieName string

	// OriginValidationURL is the URL the iframe sends a GET request to, with the 'client_id' and 'origin' query
	// parameters, to check that the origin of a message is an origin of the client. A 2xx response allows the origin
	// and a 4xx response other than 408 or 429 rejects it, and both are kept for the life of the page; any other
	// response is retried on the next message. Empty rejects every origin. See Fosite.ValidateCheckSessionOrigin.
	OriginValidationURL string

	// ScriptNonce is the Content-Security-Policy nonce of the script element. Empty omits the attribute.
	ScriptNonce string
}

func checkSessionIFrameHTMLTemplate(ctx context.Context, c Configurator) *template.Template {
	if p, ok := c.(CheckSessionIFrameHTMLTemplateProvider); ok {
		if t := p.GetCheckSessionIFrameHTMLTemplate(ctx); t != nil {
			return t
		}
	}

	return DefaultCheckSessionIFrameTemplate
}

// WriteCheckSessionIFrame writes the OpenID Connect Session Management 1.0 OP iframe page served at the
// check_session_iframe URL, rendered with the data from the template of a CheckSessionIFrameHTMLTemplateProvider, or
// from DefaultCheckSessionIFrameTemplate. The page is loaded in an iframe on
// the pages of Relying Parties, so the caller must not deny framing it.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
func (f *Fosite) WriteCheckSessionIFrame(ctx context.Context, rw http.ResponseWriter, data CheckSessionIFrameData) {
	// ASVS v5.0.0-14.3.2: responses about the session must not be cached in browsers; Cache-Control: no-store is set.
	rw.Header().Set(consts.HeaderCacheControl, consts.CacheControlNoStore)

	var buf bytes.Buffer

	// ASVS v5.0.0-1.1.2, v5.0.0-1.2.1: output must be encoded for its context as the final step; html/template escapes
	// the data where it is placed in the page.
	if err := checkSessionIFrameHTMLTemplate(ctx, f.Config).Execute(&buf, data); err != nil {
		// ASVS v5.0.0-16.5.1: a generic message must be returned for an unexpected error; only the status code is sent.
		rw.WriteHeader(http.StatusInternalServerError)

		return
	}

	// ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; HTML with a UTF-8 charset.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeTextHTML)

	_, _ = rw.Write(buf.Bytes())
}

// ValidateCheckSessionOrigin returns nil when the origin is the origin of one of the redirect URIs of the client. The
// check_session_iframe must reject messages from any other origin. A failure to look the client up has a 5xx or the 429
// status, which must be answered as it is, as the page keeps any other 4xx response as a rejection.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
// See: https://openid.net/specs/openid-connect-session-1_0.html#Security
func (f *Fosite) ValidateCheckSessionOrigin(ctx context.Context, clientID, origin string) (err error) {
	parsed, perr := url.Parse(origin)
	// ASVS v5.0.0-2.2.1: input must match its expected structure; an origin with more than a scheme, host and port is
	// refused.
	if perr != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The origin '%s' is not a serialized origin.", origin))
	}

	expected, ok := SessionStateOrigin(parsed)
	// ASVS v5.0.0-2.2.1: input must match its expected structure; an origin that is not in its serialized form is
	// refused.
	if !ok || expected != origin {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The origin '%s' is not a serialized origin.", origin))
	}

	var client Client

	if client, err = GetClient(ctx, f.Config, f.Store, clientID); err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(ErrInvalidClient.WithWrap(err).WithDebugError(err))
	}

	for _, raw := range client.GetRedirectURIs() {
		if redirect, rerr := url.Parse(raw); rerr == nil {
			// ASVS v5.0.0-3.5.5: a postMessage from an untrusted origin must be discarded; the origin must be that of a
			// redirect URI registered for the client.
			if other, ok := SessionStateOrigin(redirect); ok && other == origin {
				return nil
			}
		}
	}

	return errorsx.WithStack(ErrInvalidRequest.WithHintf("The origin '%s' is not an origin of a redirect URI of the OAuth 2.0 Client.", origin))
}
