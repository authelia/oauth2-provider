// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"authelia.com/provider/oauth2/internal/ssfjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// SSFStreamStatusRequester is a validated and authorized request to the SSF stream status endpoint.
type SSFStreamStatusRequester interface {
	// GetMethod returns the HTTP method of the request.
	GetMethod() (method string)

	// GetClient returns the client that owns the Access Token, which is the stream owner.
	GetClient() (client Client)

	// GetStreamID returns the 'stream_id' query parameter, or empty. It is only read for GET.
	GetStreamID() (id string)

	// GetBody returns the decoded request body. It is nil unless the method is POST.
	GetBody() (body *SSFStreamStatusRequestBody)
}

// SSFStreamStatusRequestBody is the decoded body of a stream status update.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.2
type SSFStreamStatusRequestBody struct {
	StreamID string  `json:"stream_id"`
	Status   string  `json:"status"`
	Reason   *string `json:"reason"`
}

// UnmarshalJSON decodes the body. A member is matched by its exact name, and a repeated member name is an error (RFC
// 8259 Section 4).
func (b *SSFStreamStatusRequestBody) UnmarshalJSON(data []byte) (err error) {
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON must be parsed safely and consistently. Repeated members are
	// refused and only the listed ones are read.
	return ssfjson.UnmarshalMembers(data, map[string]any{
		ssfStreamQueryStreamID: &b.StreamID,
		"status":               &b.Status,
		"reason":               &b.Reason,
	})
}

// SSFStreamStatus is the stream status resource.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
type SSFStreamStatus struct {
	StreamID string `json:"stream_id"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
}

// SSFStreamStatusRequest is the default SSFStreamStatusRequester.
type SSFStreamStatusRequest struct {
	Method   string
	Client   Client
	StreamID string
	Body     *SSFStreamStatusRequestBody
}

// GetMethod returns the HTTP method of the request.
func (r *SSFStreamStatusRequest) GetMethod() (method string) { return r.Method }

// GetClient returns the authenticated client.
func (r *SSFStreamStatusRequest) GetClient() (client Client) { return r.Client }

// GetStreamID returns the stream identifier of the request.
func (r *SSFStreamStatusRequest) GetStreamID() (id string) { return r.StreamID }

// GetBody returns the decoded request body.
func (r *SSFStreamStatusRequest) GetBody() (body *SSFStreamStatusRequestBody) {
	return r.Body
}

// NewSSFStreamStatusRequest authorizes the request and decodes its body. Only GET and POST are served; a read needs
// 'ssf.read' and an update 'ssf.manage'. A Content-Type header is not required, and one that is present must be
// 'application/json'.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2
func (f *Fosite) NewSSFStreamStatusRequest(ctx context.Context, r *http.Request, session Session) (requester SSFStreamStatusRequester, err error) {
	// ASVS v5.0.0-4.1.4: Only the supported HTTP methods may be used.
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return nil, &ssfMethodNotAllowedError{
			error: errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected one of '%s'.", r.Method, ssfStatusAllowedMethods).WithCode(http.StatusMethodNotAllowed)),
			allow: ssfStatusAllowedMethods,
		}
	}

	var ar AccessRequester

	if ar, _, err = f.authorizeSSFRequest(ctx, r, session, r.Method == http.MethodPost); err != nil {
		return nil, err
	}

	request := &SSFStreamStatusRequest{Method: r.Method, Client: ar.GetClient()}

	if r.Method == http.MethodGet {
		request.StreamID = r.URL.Query().Get(ssfStreamQueryStreamID)

		return request, nil
	}

	if request.Body, err = decodeSSFRequestBody[SSFStreamStatusRequestBody](f, ctx, r); err != nil {
		return nil, err
	}

	return request, nil
}

// NewSSFStreamStatusResponse reads or updates the status of a stream of the requesting client. An unknown stream and
// another client's stream give the same 404. A status change does not touch the other stream properties, and an omitted
// reason clears the stored one. An update resolves the stream policy, and a policy error gives 403. Enabling a stream
// whose stored push endpoint the SSFEndpointValidator no longer permits gives 400.
//
// A policy that cannot decide whether the update may complete returns ErrSSFStreamUpdatePending, and the response is
// then 202 with the stored status, which is not changed (SSF Section 8.1.2.2). The Receiver may send the request again
// for the result. A policy error matching ErrTemporarilyUnavailable gives 503.
//
// An application refusing a re-enable, for example of an operator-disabled stream, inspects the requester before
// calling this.
//
// The application must send a stream-updated event (NewSSFStreamUpdatedEvent) before a Transmitter-initiated stop of
// a stream, as it does not follow from a status change made here.
//
// No stream-updated event is sent for a status the Receiver sets here, a re-enable included. The event reports a
// change the Transmitter made without a request from the Receiver (SSF Section 8.1.2, Section 8.1.5), and the response
// already gives the Receiver the new status.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.5
func (f *Fosite) NewSSFStreamStatusResponse(ctx context.Context, requester SSFStreamStatusRequester) (responder SSFStreamResponder, err error) {
	config, storage, err := f.ssfStreamConfigAndStorage(ctx)
	if err != nil {
		return nil, err
	}

	clientID := requester.GetClient().GetID()

	var streamID string

	switch requester.GetMethod() {
	case http.MethodGet:
		streamID = requester.GetStreamID()
	case http.MethodPost:
		body := requester.GetBody()

		if body == nil {
			body = &SSFStreamStatusRequestBody{}
		}

		streamID = body.StreamID

		if streamID == "" {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'stream_id' is required in the request body."))
		}

		// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only the defined statuses are accepted.
		if !slices.Contains([]string{SSFStreamStatusEnabled, SSFStreamStatusPaused, SSFStreamStatusDisabled}, body.Status) {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'status' must be one of 'enabled', 'paused' or 'disabled'."))
		}
	default:
		return nil, &ssfMethodNotAllowedError{
			error: errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected one of '%s'.", requester.GetMethod(), ssfStatusAllowedMethods).WithCode(http.StatusMethodNotAllowed)),
			allow: ssfStatusAllowedMethods,
		}
	}

	if streamID == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'stream_id' query parameter is required."))
	}

	var stream *SSFStream

	// ASVS v5.0.0-8.2.2: Access to data must be limited to its owner. The stream must be one of the client.
	if stream, err = ownedSSFStream(ctx, storage, clientID, streamID); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	if requester.GetMethod() == http.MethodPost {
		if _, err = f.resolveSSFClientPolicy(ctx, config, requester.GetClient()); err != nil {
			if errors.Is(err, ErrSSFStreamUpdatePending) {
				return &SSFStreamResponse{StatusCode: http.StatusAccepted, Body: &SSFStreamStatus{StreamID: stream.StreamID, Status: stream.Status, Reason: stream.StatusReason}}, nil
			}

			return nil, err
		}

		body := requester.GetBody()

		if body.Status == SSFStreamStatusEnabled {
			// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound destinations must be allowlisted. The stored endpoint is
			// validated again before the stream is enabled.
			if err = f.validateSSFStoredDelivery(ctx, config, requester.GetClient(), stream.Delivery); err != nil {
				return nil, err
			}
		}

		stream = stream.Clone()
		stream.Status = body.Status
		stream.StatusReason = ptrString(body.Reason)

		if err = storage.UpdateSSFStreamStatus(ctx, clientID, streamID, stream.Status, stream.StatusReason); err != nil {
			return nil, ssfStreamStorageError(err)
		}
	}

	return &SSFStreamResponse{StatusCode: http.StatusOK, Body: &SSFStreamStatus{StreamID: stream.StreamID, Status: stream.Status, Reason: stream.StatusReason}}, nil
}

// WriteSSFStreamStatusResponse writes the stream status response with 'Cache-Control: no-store'.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
func (f *Fosite) WriteSSFStreamStatusResponse(ctx context.Context, rw http.ResponseWriter, requester SSFStreamStatusRequester, responder SSFStreamResponder) {
	f.writeSSFResponse(ctx, rw, responder)
}

// NewSSFStreamUpdatedEvent returns the stream-updated event for a status change, with 'reason' omitted when empty. Send
// it before a Transmitter-initiated stop of a stream and upon a Transmitter-initiated re-enable of it. It is not sent
// for a status change the Receiver requested at the status endpoint, a re-enable included.
//
// It is the only event sent on a stream that is paused or disabled, which Provider.PushSecurityEventTokenToStream
// allows for.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.5
func NewSSFStreamUpdatedEvent(status, reason string) (event *jwt.SSFStreamUpdated) {
	return &jwt.SSFStreamUpdated{Status: status, Reason: reason}
}
