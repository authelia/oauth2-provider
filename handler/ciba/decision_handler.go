// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ciba

import (
	"context"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DecisionHandler records the end user's decision on an OpenID Connect CIBA authentication request. The decision is
// written only while the stored request is pending, so of concurrent decisions exactly one is recorded.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.8
type DecisionHandler struct {
	Storage  Storage
	Strategy AuthRequestIDStrategy
	Config   interface {
		oauth2.CIBAConfigProvider
	}
}

// HandleBackChannelAuthenticationDecision stores the decided request without its 'user_code'. A request another
// decision has already decided is oauth2.ErrInvalidRequest.
func (h *DecisionHandler) HandleBackChannelAuthenticationDecision(ctx context.Context, request oauth2.BackChannelAuthenticationRequester, _ *oauth2.BackChannelAuthenticationDecisionResult) (err error) {
	switch request.GetStatus() {
	case oauth2.CIBAStatusApproved, oauth2.CIBAStatusDenied, oauth2.CIBAStatusFailed, oauth2.CIBAStatusExpired:
	default:
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The backchannel authentication request has not been decided."))
	}

	var stored oauth2.BackChannelAuthenticationRequester

	if stored, err = withoutUserCode(request); err != nil {
		return err
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: a decision must be checked and recorded as one atomic operation, so the store
	// only accepts it while the request is still pending and a second one is refused.
	err = h.Storage.DecideCIBASession(ctx, request.GetAuthRequestIDSignature(), stored)

	switch {
	case err == nil:
		return nil
	case oauth2.IsOutermostError(err, oauth2.ErrCIBADecided):
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The backchannel authentication request is already decided.").WithWrap(err).WithDebugError(err))
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errorsx.WithStack(err)
	default:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}
}

var (
	_ oauth2.BackChannelAuthenticationDecisionHandler = (*DecisionHandler)(nil)
)
