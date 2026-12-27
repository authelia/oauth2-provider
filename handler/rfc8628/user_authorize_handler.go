// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"
	"errors"
	"maps"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// UserAuthorizeHandler handles the RFC 8628 user verification request. It records the decision of the End-User, so it
// must be registered after every other oauth2.RFC8628UserAuthorizeEndpointHandler which can reject the decision.
//
// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.3
type UserAuthorizeHandler struct {
	Storage  Storage
	Strategy CodeStrategy
	Config   interface {
		oauth2.RFC8628DeviceAuthorizeConfigProvider
	}
}

// PopulateRFC8628UserAuthorizeEndpointResponse implements the Device Authorization Grant Flow's resource owner / user
// interaction as defined in RFC 8628 Section 3.3.
//
// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.3
func (d *UserAuthorizeHandler) PopulateRFC8628UserAuthorizeEndpointResponse(ctx context.Context, request oauth2.DeviceAuthorizeRequester, response oauth2.DeviceUserAuthorizeResponder) (err error) {
	status := request.GetStatus()

	// At this stage the request must be either approved or denied.
	// ASVS v5.0.0-2.3.1: steps must be completed in order, so only an explicit approval or denial can be recorded.
	if status != oauth2.DeviceAuthorizeStatusApproved && status != oauth2.DeviceAuthorizeStatusDenied {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithDebug("Failed to perform device authorization because the request status is invalid."))
	}

	response.SetStatus(oauth2.DeviceAuthorizeStatusToString(status))

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: a decision must be checked and recorded as one atomic operation, so only the
	// first counts when the storage implements DecisionStorage.
	if decider, ok := d.Storage.(DecisionStorage); ok {
		err = decider.DecideDeviceCodeSession(ctx, request.GetDeviceCodeSignature(), request)
	} else {
		err = d.Storage.UpdateDeviceCodeSession(ctx, request.GetDeviceCodeSignature(), request)
	}

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrDeviceAuthorizeDecided), oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("Cannot process the request, the user_code is either invalid or expired.").WithWrap(err).WithDebugError(err))
	case err != nil:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	return nil
}

// HandleRFC8628UserAuthorizeEndpointRequest implements the Device Authorization Grant Flow's resource owner / user
// interaction as defined in RFC 8628 Section 3.3. A user code which is not accepted is
// answered with 'invalid_grant' wrapping oauth2.ErrUserCodeUnknown, oauth2.ErrUserCodeExpired,
// oauth2.ErrUserCodeDecided or oauth2.ErrUserCodeClaimed. Unless disabled, an undecided user code is bound to the
// End-User the oauth2.RFC8628UserCodeBindingSession of the first request presenting it identifies, and refused when
// any other End-User presents it. The user
// agent contributes only the 'user_code' to the request: every other parameter it sent is removed from the form of the
// request, which is then the form of the stored device authorization request and the 'user_code'.
//
// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.3
// See: https://www.rfc-editor.org/rfc/rfc8628#section-5.1
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.3
//
//nolint:gocyclo
func (d *UserAuthorizeHandler) HandleRFC8628UserAuthorizeEndpointRequest(ctx context.Context, request oauth2.DeviceAuthorizeRequester) (err error) {
	var (
		code, signature string

		storedReq oauth2.DeviceAuthorizeRequester
	)

	if code = request.GetRequestForm().Get(consts.FormParameterUserCode); len(code) == 0 {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Cannot process the request, user_code is missing."))
	}

	if reflection.IsNil(request.GetSession()) {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Cannot process the request, the session is nil."))
	}

	// See: https://www.rfc-editor.org/rfc/rfc8628#section-5.1
	if err = d.allowUserCodeAttempt(ctx, request); err != nil {
		return err
	}

	// The stored session replaces the session of the request, so the presenting End-User is read first.
	binding, subject := d.isUserCodeSubjectBindingEnforced(ctx), ""

	if binding {
		if subject = oauth2.GetRFC8628UserCodeBindingSubject(request.GetSession()); subject == "" {
			return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Cannot process the request, the session must implement oauth2.RFC8628UserCodeBindingSession and identify the authenticated End-User presenting the user_code."))
		}
	}

	claims, ok := d.Storage.(ClaimStorage)

	// ASVS v5.0.0-16.5.3: errors must not cause a fail-open, so the code is refused when the storage cannot bind it to
	// the user.
	if binding && !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Cannot process the request, the storage must implement rfc8628.ClaimStorage to bind the user_code to the End-User presenting it."))
	}

	if signature, err = d.Strategy.RFC8628UserCodeSignature(ctx, code); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	var fallbacks []string

	if fallbacks, err = userCodeFallbackSignatures(ctx, d.Strategy, code); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	storedReq, err = d.Storage.GetDeviceCodeSessionByUserCode(ctx, signature, request.GetSession())

	for i := 0; i < len(fallbacks) && oauth2.IsOutermostError(err, oauth2.ErrNotFound); i++ {
		signature = fallbacks[i]

		storedReq, err = d.Storage.GetDeviceCodeSessionByUserCode(ctx, signature, request.GetSession())
	}

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errUserCode(oauth2.ErrUserCodeUnknown)
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidatedDeviceCode):
		return errUserCode(oauth2.ErrUserCodeDecided)
	case err != nil:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	// The parameters of the authorization request are those the client sent in the device authorization request.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.3
	// ASVS v5.0.0-15.3.7: parameters must come from the expected source, so everything the browser sent except the user
	// code is discarded.
	maps.DeleteFunc(request.GetRequestForm(), func(key string, _ []string) bool {
		return key != consts.FormParameterUserCode
	})

	request.Merge(storedReq)

	client := request.GetClient()

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the device code
	// grant.
	if !client.GetGrantTypes().Has(string(oauth2.GrantTypeDeviceCode)) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The requested OAuth 2.0 Client does not have the 'urn:ietf:params:oauth:grant-type:device_code' grant."))
	}

	session := request.GetSession()

	if reflection.IsNil(session) {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Cannot process the request, the stored session is nil."))
	}

	// ASVS v5.0.0-6.6.2: an out-of-band code must be bound to its request, so the loaded request must hold the
	// presented user code.
	if request.GetUserCodeSignature() != signature {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Cannot process the request, user code signature mismatch."))
	}

	// ASVS v5.0.0-6.5.1: an out-of-band code must only be usable once, so one which was already decided is refused.
	if !isUndecided(request.GetStatus()) {
		return errUserCode(oauth2.ErrUserCodeDecided)
	}

	// ASVS v5.0.0-6.5.5: an out-of-band code must have a defined lifetime, so an expired user code is refused.
	if session.GetExpiresAt(oauth2.UserCode).Before(oauth2.GetClock(ctx, d.Config).NowUTC()) {
		return errUserCode(oauth2.ErrUserCodeExpired)
	}

	if !binding {
		return nil
	}

	// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.3
	return d.claim(ctx, claims, request, subject)
}

func (d *UserAuthorizeHandler) allowUserCodeAttempt(ctx context.Context, request oauth2.DeviceAuthorizeRequester) (err error) {
	config, ok := d.Config.(oauth2.RFC8628UserCodeRateLimiterProvider)
	if !ok {
		return nil
	}

	limiter := config.GetRFC8628UserCodeRateLimiter(ctx)
	if limiter == nil {
		return nil
	}

	// ASVS v5.0.0-6.6.3: an out-of-band code must be protected from brute force by rate limiting, which this does when
	// RFC8628UserCodeRateLimiter is set, which is not the default.
	if err = limiter.AllowRFC8628UserCodeAttempt(ctx, request); err == nil {
		return nil
	}

	if _, ok := errors.AsType[*oauth2.RFC6749Error](err); ok {
		return err
	}

	return errorsx.WithStack(oauth2.ErrTooManyRequests.WithHint("Too many user_code attempts have been made.").WithWrap(err).WithDebugError(err))
}

func (d *UserAuthorizeHandler) isUserCodeSubjectBindingEnforced(ctx context.Context) (enforce bool) {
	if config, ok := d.Config.(oauth2.RFC8628UserCodeSubjectBindingProvider); ok {
		return config.GetRFC8628UserCodeSubjectBinding(ctx)
	}

	return true
}

func (d *UserAuthorizeHandler) claim(ctx context.Context, storage ClaimStorage, request oauth2.DeviceAuthorizeRequester, subject string) (err error) {
	// ASVS v5.0.0-6.6.2, v5.0.0-15.4.2: an out-of-band code must not be usable by someone else, so it is bound
	// atomically to the first user who presents it.
	switch err = storage.ClaimDeviceCodeSession(ctx, request.GetDeviceCodeSignature(), subject); {
	case err == nil:
	case oauth2.IsOutermostError(err, oauth2.ErrUserCodeClaimed):
		return errUserCode(oauth2.ErrUserCodeClaimed)
	case oauth2.IsOutermostError(err, oauth2.ErrDeviceAuthorizeDecided):
		return errUserCode(oauth2.ErrUserCodeDecided)
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errUserCode(oauth2.ErrUserCodeUnknown)
	default:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	request.SetStatus(oauth2.DeviceAuthorizeStatusClaimed)

	if claimant, ok := request.(oauth2.DeviceAuthorizeClaimRequester); ok {
		claimant.SetClaimSubject(subject)
	}

	return nil
}

func isUndecided(status oauth2.DeviceAuthorizeStatus) bool {
	return status == oauth2.DeviceAuthorizeStatusNew || status == oauth2.DeviceAuthorizeStatusClaimed
}

func errUserCode(cause error) (err error) {
	// ASVS v5.0.0-16.5.1: errors must not reveal internal detail, so the user gets one message whether the code is
	// unknown, expired, decided or taken.
	return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("Cannot process the request, the user_code is either invalid or expired.").WithWrap(cause).WithDebugError(cause))
}

var (
	_ oauth2.RFC8628UserAuthorizeEndpointHandler = (*UserAuthorizeHandler)(nil)
)
