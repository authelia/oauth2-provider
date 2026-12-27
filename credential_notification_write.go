// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// WriteCredentialNotificationResponse completes a Notification Request. An event and description identical to the
// last recorded for the 'notification_id' is answered without calling the hook. Any other is passed to
// CredentialIssuerConfig.Notifications and, once it succeeds, recorded. Success is a 204 without a body and with
// 'Cache-Control: no-store'; a failure is written as WriteCredentialNotificationError does.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.2
func (f *Fosite) WriteCredentialNotificationResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, notification *CredentialNotification) {
	if notification == nil || notification.Record == nil {
		f.WriteCredentialNotificationError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Notification Request is nil.")))

		return
	}

	if err := f.handleCredentialNotification(ctx, notification); err != nil {
		f.WriteCredentialNotificationError(ctx, rw, r, err)

		return
	}

	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. The response is sent with no-store.
	setNoStoreHeaders(rw.Header())

	if !reflection.IsNil(notification.Requester) {
		f.writeDPoPNonceOnSuccess(ctx, rw, notification.Requester)
	}

	// OpenID4VCI 1.0 Section 11.2.
	rw.WriteHeader(http.StatusNoContent)
}

// WriteCredentialNotificationError writes an error response for the Notification Endpoint as WriteCredentialError
// does.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
func (f *Fosite) WriteCredentialNotificationError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	f.WriteCredentialError(ctx, rw, r, err)
}

// handleCredentialNotification passes a distinct event to the hook and records it.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
func (f *Fosite) handleCredentialNotification(ctx context.Context, notification *CredentialNotification) (err error) {
	var config *CredentialIssuerConfig

	if config, err = f.credentialOfferIssuer(ctx); err != nil {
		return err
	}

	storage, ok := f.credentialNotificationStorage(config)
	if !ok {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The Notification Endpoint is not available.").WithCode(http.StatusNotFound))
	}

	signature, event, description := notification.Record.Signature, notification.Event, notification.Description

	// OpenID4VCI 1.0 Section 11: identical notifications are idempotent.
	if notification.Record.Count > 0 && notification.Record.LastEvent == event && notification.Record.LastDescription == description {
		return nil
	}

	if err = config.Notifications.HandleCredentialNotification(ctx, notification); err != nil {
		if _, ok = AsRFC6749Error(err); ok {
			return err
		}

		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if err = storage.UpdateCredentialNotificationSession(ctx, signature, event, description); err != nil {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}
