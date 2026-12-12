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

// DefaultCheckSessionIFrameTemplate is the HTML template of the OpenID Connect Session Management 1.0 OP iframe
// served at the check_session_iframe URL. Its 'session_state' calculation is the one of NewSessionState.
//
// For each message of the form Client ID + " " + Session State it posts back 'error' when the message is malformed,
// the origin of the message is not an origin of the client, or the OP User Agent state cannot be read, 'changed' when
// the 'session_state' value does not match, and 'unchanged' when it does. A user agent which blocks third-party cookies
// cannot read the state, so the iframe posts 'error', which a Relying Party must not react to with a re-authentication.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
// See: https://openid.net/specs/openid-connect-session-1_0.html#ThirdPartyContent
var DefaultCheckSessionIFrameTemplate = template.Must(template.New("check_session_iframe").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Check Session</title></head>
<body>
<script{{ with .ScriptNonce }} nonce="{{ . }}"{{ end }}>
(function () {
	"use strict";

	var cookieName = {{ .UserAgentStateCookieName }};
	var originValidationURL = {{ .OriginValidationURL }};
	var origins = new Map();

	function readUserAgentState() {
		var cookies = document.cookie ? document.cookie.split("; ") : [];

		for (var i = 0; i < cookies.length; i++) {
			var j = cookies[i].indexOf("=");

			if (j > 0 && cookies[i].slice(0, j) === cookieName) {
				return cookies[i].slice(j + 1);
			}
		}

		return null;
	}

	function hasStorageAccess() {
		if (typeof document.hasStorageAccess !== "function") {
			return Promise.resolve(true);
		}

		return document.hasStorageAccess().catch(function () { return false; });
	}

	function isClientOrigin(clientID, origin) {
		if (!originValidationURL) {
			return Promise.resolve(false);
		}

		var key = clientID + " " + origin;

		if (!origins.has(key)) {
			var url = new URL(originValidationURL, window.location.href);

			url.searchParams.set("client_id", clientID);
			url.searchParams.set("origin", origin);

			origins.set(key, fetch(url.toString(), { credentials: "omit", cache: "no-store" }).then(function (response) {
				if (!response.ok && (response.status < 400 || response.status >= 500 || response.status === 408 || response.status === 429)) {
					origins.delete(key);
				}

				return response.ok;
			}, function () {
				origins.delete(key);

				return false;
			}));
		}

		return origins.get(key);
	}

	function sha256Hex(value) {
		return crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)).then(function (digest) {
			return Array.from(new Uint8Array(digest), function (b) { return b.toString(16).padStart(2, "0"); }).join("");
		});
	}

	window.addEventListener("message", function (event) {
		var source = event.source, origin = event.origin, data = event.data;

		if (!source || typeof origin !== "string" || origin === "null") {
			return;
		}

		function reply(status) {
			source.postMessage(status, origin);
		}

		var i = typeof data === "string" ? data.lastIndexOf(" ") : -1;

		if (i <= 0) {
			reply("error");

			return;
		}

		var clientID = data.slice(0, i), sessionState = data.slice(i + 1), j = sessionState.lastIndexOf(".");

		if (j <= 0 || j === sessionState.length - 1) {
			reply("error");

			return;
		}

		var salt = sessionState.slice(j + 1);

		isClientOrigin(clientID, origin).then(function (allowed) {
			if (!allowed) {
				reply("error");

				return;
			}

			return hasStorageAccess().then(function (granted) {
				var state = granted ? readUserAgentState() : null;

				if (state === null) {
					reply("error");

					return;
				}

				return sha256Hex(clientID + " " + origin + " " + state + " " + salt).then(function (hash) {
					reply(hash + "." + salt === sessionState ? "unchanged" : "changed");
				});
			});
		}).catch(function () {
			reply("error");
		});
	});
})();
</script>
</body>
</html>
`))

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
	rw.Header().Set(consts.HeaderCacheControl, consts.CacheControlNoStore)

	var buf bytes.Buffer

	if err := checkSessionIFrameHTMLTemplate(ctx, f.Config).Execute(&buf, data); err != nil {
		rw.WriteHeader(http.StatusInternalServerError)

		return
	}

	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeTextHTML)

	_, _ = rw.Write(buf.Bytes())
}

// ValidateCheckSessionOrigin returns nil when the origin is the origin of one of the redirect URIs of the client. The
// check_session_iframe must reject messages from any other origin.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
// See: https://openid.net/specs/openid-connect-session-1_0.html#Security
func (f *Fosite) ValidateCheckSessionOrigin(ctx context.Context, clientID, origin string) (err error) {
	parsed, perr := url.Parse(origin)
	if perr != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The origin '%s' is not a serialized origin.", origin))
	}

	expected, ok := SessionStateOrigin(parsed)
	if !ok || expected != origin {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The origin '%s' is not a serialized origin.", origin))
	}

	var client Client

	if client, err = f.Store.GetClient(ctx, clientID); err != nil {
		return errorsx.WithStack(ErrInvalidClient.WithWrap(err).WithDebugError(err))
	}

	for _, raw := range client.GetRedirectURIs() {
		if redirect, rerr := url.Parse(raw); rerr == nil {
			if other, ok := SessionStateOrigin(redirect); ok && other == origin {
				return nil
			}
		}
	}

	return errorsx.WithStack(ErrInvalidRequest.WithHintf("The origin '%s' is not an origin of a redirect URI of the OAuth 2.0 Client.", origin))
}
