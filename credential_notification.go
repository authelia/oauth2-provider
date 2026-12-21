// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialNotificationRecord is the stored state of a 'notification_id'. The 'notification_id' is stored only as the
// signature of the CredentialIssuerStrategy. The record is bound to the request ID of the grant, which refreshed
// access tokens keep, and keeps the last event so identical repeats are not passed to the hook again.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
type CredentialNotificationRecord struct {
	// Signature is the signature of the 'notification_id'.
	Signature string

	// RequestID is the request ID of the grant the 'notification_id' is bound to.
	RequestID string

	// Subject is the subject of the session of the grant.
	Subject string

	// ConfigurationID is the identifier of the credential configuration of the issued credentials.
	ConfigurationID string

	// Count is the number of events recorded.
	Count int

	// LastEvent is the 'event' last recorded, or empty when none has been.
	LastEvent string

	// LastDescription is the 'event_description' last recorded.
	LastDescription string

	// ExpiresAt is the instant from which the 'notification_id' is expired.
	ExpiresAt time.Time
}

// CredentialNotificationStorage is the storage of 'notification_id' records, looked up by the signature of their
// 'notification_id'. The signature comes from CredentialIssuerStrategy.CredentialOfferHandleSignature, which also signs
// Credential Offer handles and deferred transaction IDs, so an implementation must keep notification records in their
// own key space. An unknown signature returns an error wrapping ErrNotFound. The getter returns an expired record
// unchanged, and the caller checks CredentialNotificationRecord.ExpiresAt.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
type CredentialNotificationStorage interface {
	// CreateCredentialNotificationSession stores the record.
	CreateCredentialNotificationSession(ctx context.Context, record *CredentialNotificationRecord) (err error)

	// GetCredentialNotificationSession returns the record with the signature.
	GetCredentialNotificationSession(ctx context.Context, signature string) (record *CredentialNotificationRecord, err error)

	// UpdateCredentialNotificationSession records the event and description as the last of the record with the
	// signature and increments its count.
	UpdateCredentialNotificationSession(ctx context.Context, signature, event, description string) (err error)
}

// CredentialNotification is a validated Notification Request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
type CredentialNotification struct {
	// Record is the stored record the 'notification_id' names, as it was before this notification.
	Record *CredentialNotificationRecord

	// Event is the 'event' of the request.
	Event string

	// Description is the 'event_description' of the request, or empty.
	Description string

	// Requester is the introspected access token.
	Requester AccessRequester
}

// CredentialNotificationHandler receives the events of Notification Requests.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
type CredentialNotificationHandler interface {
	// HandleCredentialNotification handles an event which differs from the last one recorded for its
	// 'notification_id'. An *RFC6749Error is returned to the Wallet as is, and any other error as ErrServerError;
	// either leaves the record unchanged. The hook must tolerate repeated calls for the same event: concurrent
	// identical requests may each reach it, and so does a retry after the record could not be updated.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
	HandleCredentialNotification(ctx context.Context, notification *CredentialNotification) (err error)
}

// NewCredentialNotificationRequest authorizes and validates a Notification Request. The access token is validated as
// by NewCredentialRequest, and must be from the grant the 'notification_id' is bound to. A malformed request or an
// invalid 'event' or 'event_description' is an ErrInvalidNotificationRequest, and an unknown, expired or foreign
// 'notification_id' is an ErrInvalidNotificationID. The endpoint is an ErrInvalidRequest with HTTP 404 unless
// notifications are enabled.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
func (f *Fosite) NewCredentialNotificationRequest(ctx context.Context, r *http.Request, session Session) (notification *CredentialNotification, err error) {
	// OpenID4VCI 1.0 Section 11.1.
	if r.Method != http.MethodPost {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("HTTP method must be 'POST'.").WithDebugf("HTTP method is '%s'.", r.Method).WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodPost))
	}

	var config *CredentialIssuerConfig

	if config, err = f.credentialOfferIssuer(ctx); err != nil {
		return nil, err
	}

	storage, ok := f.credentialNotificationStorage(config)
	if !ok {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The Notification Endpoint is not available.").WithCode(http.StatusNotFound))
	}

	var (
		body []byte
		ar   AccessRequester
	)

	// OpenID4VCI 1.0 Section 10: encryption covers only the Credential and Deferred Credential Endpoints.
	if body, _, ar, _, err = f.authorizeCredentialIssuerRequest(ctx, r, session, config, config.NotificationEndpoint, nil); err != nil {
		// OpenID4VCI 1.0 Section 11.3.
		if errors.Is(err, ErrInvalidCredentialRequest) {
			return nil, errorsx.WithStack(ErrInvalidNotificationRequest.WithHint("The Notification Request must be a JSON body with the media type 'application/json'.").WithWrap(err).WithDebug(ErrorToRFC6749Error(err).HintField))
		}

		return nil, err
	}

	var members map[string]json.RawMessage

	if members, err = decodeCredentialRequestObject(body); err != nil {
		return nil, errorsx.WithStack(ErrInvalidNotificationRequest.WithHint("The Notification Request must be a JSON object without repeated parameters.").WithWrap(err).WithDebugError(err))
	}

	notification = &CredentialNotification{Requester: ar}

	var value string

	if value, notification.Event, notification.Description, err = credentialNotificationParameters(members); err != nil {
		return nil, err
	}

	if notification.Record, err = f.credentialNotificationRecord(ctx, config, storage, ar, value); err != nil {
		return nil, err
	}

	return notification, nil
}

// credentialNotificationParameters returns the 'notification_id', 'event' and 'event_description' of a Notification
// Request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
func credentialNotificationParameters(members map[string]json.RawMessage) (id, event, description string, err error) {
	var found bool

	if id, found, err = credentialNotificationString(members, vciParameterNotificationID); err != nil {
		return "", "", "", err
	} else if !found {
		return "", "", "", errorsx.WithStack(ErrInvalidNotificationRequest.WithHintf("The '%s' parameter is required.", vciParameterNotificationID))
	}

	if event, found, err = credentialNotificationString(members, vciParameterEvent); err != nil {
		return "", "", "", err
	} else if !found {
		return "", "", "", errorsx.WithStack(ErrInvalidNotificationRequest.WithHintf("The '%s' parameter is required.", vciParameterEvent))
	}

	switch event {
	case CredentialNotificationEventAccepted, CredentialNotificationEventFailure, CredentialNotificationEventDeleted:
	default:
		return "", "", "", errorsx.WithStack(ErrInvalidNotificationRequest.WithHintf("The '%s' parameter must be one of '%s', '%s' or '%s'.", vciParameterEvent, CredentialNotificationEventAccepted, CredentialNotificationEventFailure, CredentialNotificationEventDeleted).WithDebugf("The '%s' parameter is '%s'.", vciParameterEvent, event))
	}

	if description, _, err = credentialNotificationString(members, vciParameterEventDescription); err != nil {
		return "", "", "", err
	}

	// OpenID4VCI 1.0 Section 11.1.
	if !isCredentialNotificationDescription(description) {
		return "", "", "", errorsx.WithStack(ErrInvalidNotificationRequest.WithHintf("The '%s' parameter contains characters which are not permitted.", vciParameterEventDescription))
	}

	return id, event, description, nil
}

func credentialNotificationString(members map[string]json.RawMessage, name string) (value string, found bool, err error) {
	var raw json.RawMessage

	if raw, found = members[name]; !found {
		return "", false, nil
	}

	if !isJSONKind(raw, '"') || json.Unmarshal(raw, &value) != nil {
		return "", true, errorsx.WithStack(ErrInvalidNotificationRequest.WithHintf("The '%s' parameter must be a string.", name))
	}

	return value, true, nil
}

// isCredentialNotificationDescription reports whether every byte of value is within %x20-21 / %x23-5B / %x5D-7E.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
func isCredentialNotificationDescription(value string) bool {
	for i := range len(value) {
		switch c := value[i]; {
		case c < 0x20, c == 0x22, c == 0x5C, c > 0x7E:
			return false
		}
	}

	return true
}

// credentialNotificationRecord returns the unexpired record the 'notification_id' names, which must be bound to the
// grant of the access token.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
func (f *Fosite) credentialNotificationRecord(ctx context.Context, config *CredentialIssuerConfig, storage CredentialNotificationStorage, ar AccessRequester, value string) (record *CredentialNotificationRecord, err error) {
	if reflection.IsNil(config.Strategy) {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var signature string

	// The handle strategy is shared by Credential Offer handles, transaction IDs and notification IDs.
	if signature, err = config.Strategy.CredentialOfferHandleSignature(ctx, value); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errInvalidNotificationID(err, "The 'notification_id' was not issued by the Credential Issuer.")
		}

		return nil, credentialStrategyError(err)
	}

	if record, err = storage.GetCredentialNotificationSession(ctx, signature); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errInvalidNotificationID(err, "The 'notification_id' is not stored.")
		}

		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	switch {
	case record.RequestID == "" || record.RequestID != ar.GetID():
		return nil, errInvalidNotificationID(nil, "The 'notification_id' is bound to another grant.")
	case !GetClock(ctx, f.Config).NowUTC().Before(record.ExpiresAt):
		return nil, errInvalidNotificationID(nil, "The 'notification_id' has expired.")
	}

	return record, nil
}

// credentialNotificationStorage returns the notification storage when notifications are enabled: the Notification
// Endpoint and handler are configured and the storage implements CredentialNotificationStorage.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
func (f *Fosite) credentialNotificationStorage(config *CredentialIssuerConfig) (storage CredentialNotificationStorage, ok bool) {
	if config == nil || config.NotificationEndpoint == "" || reflection.IsNil(config.Notifications) {
		return nil, false
	}

	storage, ok = f.Store.(CredentialNotificationStorage)

	return storage, ok
}

// newCredentialNotificationID stores a 'notification_id' bound to the request ID of the grant and returns it, or
// returns an empty value when notifications are not enabled or the grant has no request ID.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
func (f *Fosite) newCredentialNotificationID(ctx context.Context, config *CredentialIssuerConfig, requestID, subject, configurationID string) (value string, err error) {
	var record *CredentialNotificationRecord

	if value, record, err = f.newCredentialNotificationRecord(ctx, config, requestID, subject, configurationID); err != nil {
		return "", err
	}

	if err = f.createCredentialNotificationRecord(ctx, config, record); err != nil {
		return "", err
	}

	return value, nil
}

// newCredentialNotificationRecord returns a 'notification_id' bound to the request ID of the grant and its record
// without storing it, or an empty value and a nil record when notifications are not enabled or the grant has no
// request ID.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
func (f *Fosite) newCredentialNotificationRecord(ctx context.Context, config *CredentialIssuerConfig, requestID, subject, configurationID string) (value string, record *CredentialNotificationRecord, err error) {
	if _, ok := f.credentialNotificationStorage(config); !ok || requestID == "" {
		return "", nil, nil
	}

	if reflection.IsNil(config.Strategy) {
		return "", nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var signature string

	if value, signature, err = config.Strategy.NewCredentialOfferHandle(ctx); err != nil {
		return "", nil, credentialStrategyError(err)
	}

	record = &CredentialNotificationRecord{
		Signature:       signature,
		RequestID:       requestID,
		Subject:         subject,
		ConfigurationID: configurationID,
		ExpiresAt:       GetClock(ctx, f.Config).NowUTC().Add(positiveOr(config.NotificationLifespan, defaultCredentialNotificationLifespan)),
	}

	return value, record, nil
}

// createCredentialNotificationRecord stores the record, which is nil when notifications are not enabled.
func (f *Fosite) createCredentialNotificationRecord(ctx context.Context, config *CredentialIssuerConfig, record *CredentialNotificationRecord) (err error) {
	storage, ok := f.credentialNotificationStorage(config)
	if !ok || record == nil {
		return nil
	}

	if err = storage.CreateCredentialNotificationSession(ctx, record); err != nil {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}

func errInvalidNotificationID(cause error, debug string) error {
	rfc := ErrInvalidNotificationID.WithHint("The 'notification_id' is unknown, expired, or bound to another grant.").WithDebug(debug)

	if cause != nil {
		rfc = rfc.WithWrap(cause)
	}

	return errorsx.WithStack(rfc)
}
