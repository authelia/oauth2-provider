// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ciba

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// TokenHandler redeems the 'auth_req_id' of an OpenID Connect CIBA authentication request at the token endpoint for
// poll and ping clients.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
type TokenHandler struct {
	Storage  Storage
	Strategy AuthRequestIDStrategy
	Config   interface {
		oauth2.CIBAConfigProvider
	}
}

// TokenEndpointHandler is the token endpoint handler for the 'urn:openid:params:grant-type:ciba' grant type.
type TokenEndpointHandler struct {
	hoauth2.GenericCodeTokenEndpointHandler
}

// ValidateGrantTypes returns 'unauthorized_client' unless the client uses the poll or ping token delivery mode and is
// registered for the 'urn:openid:params:grant-type:ciba' grant type. Tokens issued internally for an approved push
// request are exempt, as a push client is not registered for the grant type.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
func (c *TokenHandler) ValidateGrantTypes(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if oauth2.IsInternalIssuance(ctx) {
		return nil
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so one registered for push delivery cannot poll
	// the token endpoint.
	switch oauth2.GetCIBADeliveryMode(request.GetClient()) {
	case consts.CIBAModePoll, consts.CIBAModePing:
	default:
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not registered for the 'poll' or 'ping' token delivery mode."))
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the CIBA grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeOpenIDCIBA) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'urn:openid:params:grant-type:ciba'."))
	}

	return nil
}

// ValidateCodeAndSession validates the 'auth_req_id' against the authentication request with the configured strategy.
func (c *TokenHandler) ValidateCodeAndSession(ctx context.Context, _ oauth2.AccessRequester, authorizeRequest oauth2.Requester, code string) (err error) {
	return c.Strategy.ValidateCIBAAuthRequestID(ctx, authorizeRequest, code)
}

// GetCodeAndSession loads the authentication request for the 'auth_req_id' parameter and decides the outcome of this
// poll: 'invalid_grant' for an unknown request or one issued to another client, 'unauthorized_client' for a push
// request, 'expired_token', 'access_denied', 'transaction_failed', 'slow_down' and 'authorization_pending'. An approved
// request is returned for issuance. A pending request is held open for the long polling timeout, if enabled, and only
// the latest poll recorded for a request redeems it: a held poll answers 'authorization_pending' once another poll is
// recorded, which its poll ID tells apart from one recorded with the same time, and 'invalid_grant' without revoking
// the grant when the request is invalidated while it is held. A first poll is never 'slow_down'. Tokens
// issued internally for an approved push request skip the push rejection and the polling checks.
//
// The DPoP proof of a poll is validated once the request is approved, so a poll carrying one is held only while the
// proof and, when a server nonce is required, its nonce remain acceptable. An 'authorization_pending' or 'slow_down'
// answer to a poll whose proof has no nonce, has one which is not valid, has one which expires before the long polling
// timeout would otherwise end the hold, or has one which no longer remains valid by the time the poll is recorded or
// the request is read, supplies a new nonce in the DPoP-Nonce header, which the client uses for its next request once
// the interval has elapsed. An approval read once the proof or its nonce no longer remains acceptable is answered
// 'authorization_pending' and redeemed by the next poll; every other outcome is answered as it is read. When the
// oauth2.DPoPStrategy does not report the expiry as an oauth2.DPoPNonceExpiryStrategy, the nonce is validated on every
// read of a held poll instead.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
// See: https://www.rfc-editor.org/rfc/rfc9449#section-4.3
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8.2
func (c *TokenHandler) GetCodeAndSession(ctx context.Context, request oauth2.AccessRequester) (code string, signature string, r oauth2.Requester, err error) {
	if code = request.GetRequestForm().Get(consts.FormParameterAuthReqID); code == "" {
		return "", "", nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The 'auth_req_id' parameter is required."))
	}

	if signature, err = c.Strategy.CIBAAuthRequestIDSignature(ctx, code); err != nil {
		if !hoauth2.IsTokenRejection(err) {
			return "", "", nil, errorsx.WithStack(oauth2.ServerFailureError(err))
		}

		return "", "", nil, errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'auth_req_id' is invalid.").WithWrap(err).WithDebugError(err))
	}

	var (
		session = request.GetSession()
		base    oauth2.Session
		stored  oauth2.BackChannelAuthenticationRequester
		pending bool
	)

	if session != nil {
		base = session.Clone()
	}

	stored, err = c.Storage.GetCIBASession(ctx, signature, session)

	if r, pending, err = c.evaluate(ctx, request, code, stored, err); !pending {
		return code, signature, r, err
	}

	now := requestedAt(request, oauth2.GetClock(ctx, c.Config))

	interval := stored.GetPollingInterval()
	if interval <= 0 {
		interval = c.Config.GetCIBAPollingInterval(ctx)
	}

	hold := c.longPollingTimeout(ctx, request.GetClient(), now)

	// The client waits the interval between polling requests, measured from the instant the previous one was sent, not
	// before the first, so a poll is only early when one was made before it. The interval grows by 5 seconds for this
	// and every later request after each 'slow_down'.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
	// ASVS v5.0.0-2.4.1: excessive calls must be limited, so a client polling faster than the interval is answered with
	// 'slow_down'.
	if last := stored.GetLastPolled(); !last.IsZero() && now.Before(last.Add(interval)) {
		return code, signature, nil, c.slowDown(ctx, signature, stored, now, interval, hold.nonce)
	}

	// The poll is recorded before it is held open, so a poll overlapping it is answered 'slow_down' within the interval
	// and takes its place after it.
	poll := uuid.NewString()

	stored.SetLastPolled(now)
	stored.SetPollID(poll)
	stored.SetPollingInterval(interval)
	stored.SetSlowDownCount(0)

	if err = c.Storage.UpdateCIBASession(ctx, signature, stored); err != nil {
		return "", "", nil, errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if hold.timeout > 0 {
		var decided bool

		if r, decided, err = c.longPoll(ctx, request, code, signature, base, poll, &hold); decided {
			return code, signature, r, err
		}
	}

	return "", "", nil, errorsx.WithStack(withDPoPNonce(oauth2.ErrAuthorizationPending.WithHint("The end-user has not yet been authenticated."), hold.nonce))
}

// evaluate decides the outcome for a stored authentication request. It returns pending as true only for a request
// which is valid for this client and still awaits the end user's decision.
func (c *TokenHandler) evaluate(ctx context.Context, request oauth2.AccessRequester, code string, stored oauth2.BackChannelAuthenticationRequester, getErr error) (r oauth2.Requester, pending bool, err error) {
	switch {
	case oauth2.IsOutermostError(getErr, oauth2.ErrInvalidatedCIBASession):
		return stored, false, getErr
	case oauth2.IsOutermostError(getErr, oauth2.ErrNotFound):
		return nil, false, errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'auth_req_id' is unknown.").WithWrap(getErr).WithDebugError(getErr))
	case getErr != nil:
		return nil, false, errorsx.WithStack(oauth2.ServerFailureError(getErr))
	}

	// ASVS v5.0.0-6.6.2, v5.0.0-8.2.2: an out-of-band request must only be usable by the party it was made for, so only
	// the client which started it can redeem it.
	if stored.GetClient().GetID() != request.GetClient().GetID() {
		return nil, false, errorsx.WithStack(oauth2.ErrInvalidGrant.
			WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authentication request."))
	}

	internal := oauth2.IsInternalIssuance(ctx)

	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
	if !internal && (oauth2.GetCIBADeliveryMode(request.GetClient()) == consts.CIBAModePush || stored.GetDeliveryMode() == consts.CIBAModePush) {
		return nil, false, errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The authentication request uses the 'push' token delivery mode and cannot be redeemed at the token endpoint."))
	}

	// ASVS v5.0.0-6.5.5: an out-of-band request must have a defined lifetime, so an expired authentication request ID
	// is refused.
	if verr := c.Strategy.ValidateCIBAAuthRequestID(ctx, stored, code); oauth2.IsOutermostError(verr, oauth2.ErrDeviceExpiredToken) {
		return nil, false, verr
	}

	// ASVS v5.0.0-2.3.1: steps must be completed in order, so tokens are only issued once the user has approved the
	// request.
	switch stored.GetStatus() {
	case oauth2.CIBAStatusApproved:
		return stored, false, nil
	case oauth2.CIBAStatusDenied:
		return nil, false, errorsx.WithStack(oauth2.ErrAccessDenied.WithHint("The end-user denied the authentication request."))
	case oauth2.CIBAStatusFailed:
		return nil, false, errorsx.WithStack(oauth2.ErrTransactionFailed.WithDebug(stored.GetFailureCause()))
	case oauth2.CIBAStatusExpired:
		return nil, false, errorsx.WithStack(oauth2.ErrDeviceExpiredToken.WithHint("The authentication request expired before the end-user decided it."))
	default:
		if internal {
			return nil, false, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The backchannel authentication request issued internally has not been approved."))
		}

		return nil, true, nil
	}
}

// slowDown records a poll sent before the interval elapsed. It answers 'slow_down', or invalidates the request and
// answers 'invalid_request' once the configured slow down limit is exceeded.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
func (c *TokenHandler) slowDown(ctx context.Context, signature string, stored oauth2.BackChannelAuthenticationRequester, now time.Time, interval time.Duration, nonce bool) (err error) {
	count := stored.GetSlowDownCount() + 1

	stored.SetLastPolled(now)
	stored.SetPollID(uuid.NewString())
	stored.SetPollingInterval(interval + slowDownIncrement)
	stored.SetSlowDownCount(count)

	// ASVS v5.0.0-2.4.1: excessive calls must be limited, so a client which keeps polling too fast loses the request
	// when CIBASlowDownLimit is set, which is not the default.
	if limit := c.Config.GetCIBASlowDownLimit(ctx); limit > 0 && count > limit {
		if err = c.Storage.InvalidateCIBASession(ctx, signature); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrInvalidatedCIBASession) {
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}

		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The client exceeded the limit of [%d] 'slow_down' responses and the authentication request is no longer valid.", limit))
	}

	if err = c.Storage.UpdateCIBASession(ctx, signature, stored); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	return errorsx.WithStack(withDPoPNonce(oauth2.ErrSlowDown.WithHintf("The client polled within [%d] seconds of its previous request.", int(interval.Seconds())), nonce))
}

// longPollingTimeout returns how a pending poll is held open and answered. The DPoP proof of the poll is validated
// once the hold ends, so a poll carrying one is held only while the proof remains acceptable, measured from both the
// receipt of the request and the proof's 'iat', and while the server nonce it is required to carry remains valid. The
// clock skew is the one the proof is accepted with for the client, as oauth2.GetDPoPClockSkew returns.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
// See: https://www.rfc-editor.org/rfc/rfc9449#section-4.3
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8
func (c *TokenHandler) longPollingTimeout(ctx context.Context, client oauth2.Client, receivedAt time.Time) (hold pollHold) {
	hold.timeout = c.Config.GetCIBALongPollingTimeout(ctx)

	config, ok := c.Config.(oauth2.DPoPConfigProvider)
	if !ok || !config.GetDPoPEnabled(ctx) {
		return hold
	}

	r := oauth2.RequestFromContext(ctx)
	if r == nil {
		return hold
	}

	headers := r.Header.Values(consts.HeaderDPoP)
	if len(headers) == 0 {
		return hold
	}

	claims, ok := unverifiedDPoPProofClaims(headers[0])
	if len(headers) != 1 || !ok {
		return pollHold{}
	}

	now := oauth2.GetClock(ctx, c.Config).NowUTC()
	window := config.GetDPoPProofLifespan(ctx) + oauth2.GetDPoPClockSkew(ctx, config, client)

	expires := receivedAt.Add(window)

	if claims.IssuedAt != nil {
		if iat := time.Unix(int64(*claims.IssuedAt), 0); iat.Add(window).Before(expires) {
			expires = iat.Add(window)
		}
	}

	if config.GetDPoPNonceRequired(ctx) {
		expiry, revalidate, err := dpopNonceExpiry(ctx, config.GetDPoPStrategy(ctx), claims.Nonce)
		if err != nil {
			return pollHold{nonce: true}
		}

		hold.revalidate = revalidate

		if !expiry.IsZero() && expiry.Before(expires) {
			expires, hold.renew = expiry, true

			if expiry.Sub(now)-longPollingInterval < hold.timeout {
				hold.nonce = true
			}
		}
	}

	// The margin leaves time for the binding handlers to validate the proof after the last read.
	hold.deadline = expires.Add(-longPollingInterval)
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a long poll is held for no longer than the configured
	// timeout or the life of the request.
	hold.timeout = max(min(hold.timeout, hold.deadline.Sub(now)), 0)

	return hold
}

type pollHold struct {
	timeout    time.Duration
	deadline   time.Time
	nonce      bool
	renew      bool
	revalidate func(ctx context.Context) (err error)
}

func (h *pollHold) remaining(now time.Time) (timeout time.Duration) {
	if h.deadline.IsZero() {
		return h.timeout
	}

	return min(h.timeout, h.deadline.Sub(now))
}

func (h *pollHold) suppress(now time.Time, pending bool, err error) (suppress bool) {
	return (pending || err == nil) && h.expired(now)
}

func (h *pollHold) expired(now time.Time) (expired bool) {
	if h.deadline.IsZero() || now.Before(h.deadline) {
		return false
	}

	if h.renew {
		h.nonce = true
	}

	return true
}

func dpopNonceExpiry(ctx context.Context, strategy oauth2.DPoPStrategy, nonce string) (expiry time.Time, revalidate func(ctx context.Context) (err error), err error) {
	if nonce == "" {
		return time.Time{}, nil, errorsx.WithStack(oauth2.ErrUseDPoPNonce)
	}

	if strategy == nil {
		return time.Time{}, nil, nil
	}

	if s, ok := strategy.(oauth2.DPoPNonceExpiryStrategy); ok {
		if expiry, err = s.GetDPoPNonceExpiry(ctx, nonce); err != nil || !expiry.IsZero() {
			return expiry, nil, err
		}
	} else if err = strategy.ValidateDPoPNonce(ctx, nonce); err != nil {
		return time.Time{}, nil, err
	}

	return time.Time{}, func(ctx context.Context) (err error) {
		return strategy.ValidateDPoPNonce(ctx, nonce)
	}, nil
}

func requestedAt(request oauth2.AccessRequester, clock oauth2.Clock) time.Time {
	if at := request.GetRequestedAt(); !at.IsZero() {
		return at
	}

	return clock.NowUTC()
}

func withDPoPNonce(err *oauth2.RFC6749Error, nonce bool) *oauth2.RFC6749Error {
	if nonce {
		return err.WithDPoPNonce()
	}

	return err
}

// dpopProofClaims are the claims of a DPoP proof that bound how long a poll carrying it is held open.
type dpopProofClaims struct {
	Nonce    string   `json:"nonce"`
	IssuedAt *float64 `json:"iat"`
}

// unverifiedDPoPProofClaims decodes the claims of a DPoP proof without verifying it. They only shorten the hold of a
// poll; the binding handlers verify the proof itself.
func unverifiedDPoPProofClaims(proof string) (claims dpopProofClaims, ok bool) {
	segments := strings.Split(proof, ".")
	if len(segments) != 3 {
		return claims, false
	}

	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return claims, false
	}

	// ASVS v5.0.0-1.5.3: JSON must be parsed consistently, so duplicate member names are refused here as they are
	// everywhere else.
	if err = strictjson.Unmarshal(payload, &claims); err != nil {
		return claims, false
	}

	return claims, true
}

// longPoll reads the authentication request every 500 milliseconds until it is no longer pending, the timeout elapses,
// the nonce of a proof whose expiry is not known is no longer valid or the context is done. It returns decided as true
// with the outcome once the request is no longer pending.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
func (c *TokenHandler) longPoll(ctx context.Context, request oauth2.AccessRequester, code, signature string, base oauth2.Session, poll string, hold *pollHold) (r oauth2.Requester, decided bool, err error) {
	clock := oauth2.GetClock(ctx, c.Config)

	timeout := hold.remaining(clock.NowUTC())
	if timeout <= 0 {
		hold.expired(clock.NowUTC())

		return nil, false, nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	ticker := time.NewTicker(longPollingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, false, nil
		case <-timer.C:
			hold.expired(clock.NowUTC())

			return nil, false, nil
		case <-ticker.C:
		}

		var session oauth2.Session

		if base != nil {
			session = base.Clone()
		}

		stored, gerr := c.Storage.GetCIBASession(ctx, signature, session)

		if oauth2.IsOutermostError(gerr, oauth2.ErrInvalidatedCIBASession) {
			return nil, true, errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'auth_req_id' is no longer valid.").WithDebug("The authentication request was invalidated while this request was held open."))
		}

		if gerr == nil && stored != nil && stored.GetPollID() != poll {
			return nil, false, nil
		}

		var pending bool

		r, pending, err = c.evaluate(ctx, request, code, stored, gerr)

		if hold.suppress(clock.NowUTC(), pending, err) {
			return nil, false, nil
		}

		if !pending {
			return r, true, err
		}

		if hold.revalidate != nil && hold.revalidate(ctx) != nil {
			hold.nonce = true

			return nil, false, nil
		}
	}
}

// UpdateLastChecked records this request, with a poll ID of its own, as the last poll of the authentication request.
// Tokens issued internally for an approved push request are not a poll, so nothing is recorded for them.
func (c *TokenHandler) UpdateLastChecked(ctx context.Context, request oauth2.AccessRequester, authorizeRequest oauth2.Requester) (err error) {
	if oauth2.IsInternalIssuance(ctx) {
		return nil
	}

	r, ok := authorizeRequest.(oauth2.BackChannelAuthenticationRequester)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to update the backchannel authentication request because it is not of the right type."))
	}

	r.SetLastPolled(requestedAt(request, oauth2.GetClock(ctx, c.Config)))
	r.SetPollID(uuid.NewString())

	return c.Storage.UpdateCIBASession(ctx, r.GetAuthRequestIDSignature(), r)
}

// InvalidateSession invalidates the authentication request with the given 'auth_req_id' signature, so the
// 'auth_req_id' is redeemed once.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1.1
func (c *TokenHandler) InvalidateSession(ctx context.Context, signature string, _ oauth2.Requester) (err error) {
	// ASVS v5.0.0-6.5.1, v5.0.0-2.3.4: an out-of-band request must only be usable once, so redeeming it invalidates it.
	return c.Storage.InvalidateCIBASession(ctx, signature)
}

// CanOverlapRedemption reports that an 'auth_req_id' redeemed by another poll while this poll was being processed is
// not a use after its redemption: the client may cancel a poll the provider is slow to answer and make a new request,
// and a cancellation does not always reach the provider. The poll is answered 'invalid_grant' and the grant is not
// revoked. Tokens issued internally for an approved push request are not a poll and never overlap.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1.1
func (c *TokenHandler) CanOverlapRedemption(ctx context.Context, _ oauth2.AccessRequester) (overlap bool) {
	return !oauth2.IsInternalIssuance(ctx)
}

// CanSkipClientAuth always returns false: the client must be authenticated.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1
func (c *TokenHandler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) (skip bool) {
	// ASVS v5.0.0-10.4.10: confidential clients must be authenticated for token requests, and this grant never waives
	// it.
	return false
}

// CanHandleTokenEndpointRequest reports whether the 'grant_type' is exactly 'urn:openid:params:grant-type:ciba'.
func (c *TokenHandler) CanHandleTokenEndpointRequest(_ context.Context, request oauth2.AccessRequester) (handle bool) {
	return request.GetGrantTypes().ExactOne(consts.GrantTypeOpenIDCIBA)
}

// DeviceCodeSignature returns the signature of the 'auth_req_id' from the configured strategy.
func (c *TokenHandler) DeviceCodeSignature(ctx context.Context, code string) (signature string, err error) {
	return c.Strategy.CIBAAuthRequestIDSignature(ctx, code)
}

// GrantTypesSupported returns the 'urn:openid:params:grant-type:ciba' grant type when the poll or ping token delivery
// mode is enabled and the backchannel authentication endpoint is advertised, which requires its URL and its handler.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
func (c *TokenEndpointHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	handler, ok := c.CodeTokenEndpointHandler.(*TokenHandler)
	if !ok || handler.Config == nil {
		return nil
	}

	config, ok := handler.Config.(interface {
		oauth2.EndpointURLsProvider
		oauth2.BackChannelAuthenticationEndpointHandlersProvider
	})
	if !ok || config.GetEndpointURLs(ctx).BackChannelAuthentication == "" {
		return nil
	}

	if !slices.ContainsFunc(config.GetBackChannelAuthenticationEndpointHandlers(ctx), func(h oauth2.BackChannelAuthenticationEndpointHandler) bool {
		_, ok := h.(interface{ IsCIBAEndpointHandler() })

		return ok
	}) {
		return nil
	}

	modes := handler.Config.GetCIBATokenDeliveryModes(ctx)

	if slices.Contains(modes, consts.CIBAModePoll) || slices.Contains(modes, consts.CIBAModePing) {
		return []string{consts.GrantTypeOpenIDCIBA}
	}

	return nil
}

var (
	_ hoauth2.CodeTokenEndpointHandler        = (*TokenHandler)(nil)
	_ hoauth2.OverlapCodeTokenEndpointHandler = (*TokenHandler)(nil)
	_ oauth2.TokenEndpointHandler             = (*TokenEndpointHandler)(nil)
)
