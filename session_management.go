// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/url"
	"strings"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/urls"
)

// SessionStateStrategy provides the OP User Agent state of OpenID Connect Session Management 1.0, which the
// 'session_state' authorization response parameter is calculated from.
//
// The state is read from the user agent by the check_session_iframe, so it must be the exact value of a cookie the
// iframe can read. It should change when the set of users authenticated to the user agent or the authentication status
// of a client changes, and should not change otherwise. It should not identify the user, as any script on the origin
// of the authorization server can read it.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
type SessionStateStrategy interface {
	// GetUserAgentState returns the OP User Agent state of the user agent which made the authorization request. When ok
	// is false the 'session_state' parameter is omitted.
	GetUserAgentState(ctx context.Context, request AuthorizeRequester) (state string, ok bool)
}

// NewSessionState returns a 'session_state' value for the client, the origin of the redirect URI the authorization
// response is delivered to, and the OP User Agent state, using a new random salt. The value is the lowercase hex
// SHA-256 hash of the client identifier, origin, state, and salt joined by single spaces, followed by '.' and the salt,
// which is the calculation of DefaultCheckSessionIFrameTemplate.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
func NewSessionState(clientID, origin, state string) (sessionState string) {
	// ASVS v5.0.0-11.5.1: non-guessable values must have at least 128 bits of entropy from a CSPRNG; the salt is
	// crypto/rand text with that much.
	return newSessionState(clientID, origin, state, rand.Text())
}

// VerifySessionState reports whether the 'session_state' value was calculated by NewSessionState from the client,
// origin, and OP User Agent state.
func VerifySessionState(clientID, origin, state, sessionState string) (valid bool) {
	i := strings.LastIndexByte(sessionState, '.')
	if i <= 0 || i == len(sessionState)-1 {
		return false
	}

	// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant-time; the session state is compared without a
	// short circuit.
	return subtle.ConstantTimeCompare([]byte(newSessionState(clientID, origin, state, sessionState[i+1:])), []byte(sessionState)) == 1
}

// SessionStateOrigin returns the RFC 6454 origin of the URI as serialized by a user agent, which is the origin a
// 'session_state' value is calculated for. A URI without a tuple origin, such as one with a private-use scheme, has
// none, so ok is false.
//
// See: https://www.rfc-editor.org/rfc/rfc6454#section-6.2
func SessionStateOrigin(uri *url.URL) (origin string, ok bool) {
	return urls.Origin(uri)
}

func newSessionState(clientID, origin, state, salt string) string {
	// ASVS v5.0.0-11.4.3: a hash used for data integrity must be collision resistant with a 256-bit output; SHA-256
	// binds the client, origin and state.
	sum := sha256.Sum256([]byte(clientID + " " + origin + " " + state + " " + salt))

	return hex.EncodeToString(sum[:]) + "." + salt
}

// SessionStateResponseModeParameterHandler adds the OpenID Connect Session Management 1.0 'session_state' parameter to
// the successful and the error responses to an OpenID Connect authentication request, when a SessionStateStrategy is
// configured. The parameter is omitted when the redirect URI has no tuple origin or the strategy has no OP User Agent
// state. A new salt is used for every response, so the value differs for every response even when the state does not.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions
type SessionStateResponseModeParameterHandler struct {
	Config SessionStateStrategyProvider
}

// ResponseModes returns every response mode, as the parameter is returned in each of them.
func (h *SessionStateResponseModeParameterHandler) ResponseModes() ResponseModeTypes {
	return ResponseModeTypes{
		ResponseModeDefault,
		ResponseModeQuery,
		ResponseModeFragment,
		ResponseModeFormPost,
		ResponseModeJWT,
		ResponseModeQueryJWT,
		ResponseModeFragmentJWT,
		ResponseModeFormPostJWT,
	}
}

// WriteParameters sets the 'session_state' parameter.
func (h *SessionStateResponseModeParameterHandler) WriteParameters(ctx context.Context, request AuthorizeRequester, parameters url.Values) {
	if h.Config == nil || request == nil || request.GetClient() == nil || !request.GetRequestedScopes().Has(consts.ScopeOpenID) {
		return
	}

	strategy := h.Config.GetSessionStateStrategy(ctx)
	if strategy == nil {
		return
	}

	origin, ok := SessionStateOrigin(request.GetRedirectURI())
	if !ok {
		return
	}

	state, ok := strategy.GetUserAgentState(ctx, request)
	if !ok {
		return
	}

	parameters.Set(consts.FormParameterSessionState, NewSessionState(request.GetClient().GetID(), origin, state))
}

var (
	_ ResponseModeParameterHandler = (*SessionStateResponseModeParameterHandler)(nil)
)
