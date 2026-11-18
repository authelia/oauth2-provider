// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
)

// BuildFrontChannelLogout returns the front-channel logout URI of each of the supplied clients, as per OpenID Connect
// Front-Channel Logout 1.0. The caller renders each URI as the source of an iframe.
//
// The caller supplies the clients: this library does not track which clients participated in a session, does not end
// any session, and does not render any page. A result is returned for every client supplied, in the order supplied.
//
// A client is skipped when its 'frontchannel_logout_uri' is not an absolute URI without a fragment, or its scheme,
// host, and port do not match one of its redirect URIs. The URI is returned as registered.
//
// The 'iss' and 'sid' query parameters are added only for a client which registered
// 'frontchannel_logout_session_required', and are always added together. The issuer is the configured issuer, which is
// the 'iss' claim of the ID Tokens issued. The session identifier must be the 'sid' claim of the ID Tokens issued for
// the session, must have the syntax of a Client Identifier, and should have sufficient entropy to prevent guessing. A
// client which requires them is skipped when either is unavailable or the session identifier is malformed.
//
// Rendering the iframes, and detecting a user agent which blocks third-party content in them, is the caller's
// responsibility.
//
// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#ThirdPartyContent
// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#Security
//
// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout
// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#OPLogout
func (f *Fosite) BuildFrontChannelLogout(ctx context.Context, requester FrontChannelLogoutRequester) (results []FrontChannelLogoutResult) {
	clients := requester.GetClients()

	results = make([]FrontChannelLogoutResult, len(clients))

	if len(clients) == 0 {
		return results
	}

	issuer, sid := f.Config.GetIssuer(ctx), requester.GetSessionID()

	for i, client := range clients {
		results[i].ClientID = client.GetID()

		if results[i].URI, results[i].Reason = frontChannelLogoutURI(client, issuer, sid); results[i].Reason != "" {
			results[i].Skipped = true
		}
	}

	return results
}
