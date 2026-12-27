// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/iox"
	"authelia.com/provider/oauth2/internal/ssfjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// SSFStreamRequester is a validated and authorized request to the SSF stream configuration endpoint.
type SSFStreamRequester interface {
	// GetMethod returns the HTTP method of the request.
	GetMethod() (method string)

	// GetClient returns the client that owns the Access Token, which is the stream owner.
	GetClient() (client Client)

	// GetStreamID returns the 'stream_id' query parameter, or empty.
	GetStreamID() (id string)

	// GetBody returns the decoded request body. It is nil unless the method is POST, PUT or PATCH.
	GetBody() (body *SSFStreamRequestBody)
}

// SSFStreamResponder is the response of the SSF stream configuration endpoint.
type SSFStreamResponder interface {
	// GetStatusCode returns the HTTP status code.
	GetStatusCode() (code int)

	// GetBody returns the value serialized as the JSON response body. A nil body writes no content.
	GetBody() (body any)
}

// SSFStreamRequestBody is the decoded body of a stream configuration request. Create ignores the Transmitter-supplied
// properties; update compares them to the stored stream. Unlike SSFDelivery, its delivery holds the
// 'authorization_header'. A nil EventsRequested, Delivery or Description is absent. EventsRequested holds only the
// strings of the array, as a value the Transmitter does not understand is ignored.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
type SSFStreamRequestBody struct {
	EventsRequested []string                  `json:"events_requested"`
	Delivery        *SSFStreamRequestDelivery `json:"delivery"`
	Description     *string                   `json:"description"`

	StreamID        string          `json:"stream_id"`
	Issuer          *string         `json:"iss"`
	Audience        json.RawMessage `json:"aud"`
	EventsSupported []string        `json:"events_supported"`
	EventsDelivered []string        `json:"events_delivered"`

	MinVerificationInterval *int `json:"min_verification_interval"`
	InactivityTimeout       *int `json:"inactivity_timeout"`
}

// UnmarshalJSON decodes the body, dropping the values of 'events_requested' that are not strings (SSF Section 8.1.1).
// A member is matched by its exact name, and a repeated member name is an error (RFC 8259 Section 4).
func (b *SSFStreamRequestBody) UnmarshalJSON(data []byte) (err error) {
	var events ssfEventTypes

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3, v5.0.0-15.3.3: Untrusted JSON must only set the intended fields. Repeated
	// members are refused and only the listed ones are read.
	if err = ssfjson.UnmarshalMembers(data, map[string]any{
		"events_requested":          &events,
		"delivery":                  &b.Delivery,
		"description":               &b.Description,
		ssfStreamQueryStreamID:      &b.StreamID,
		"iss":                       &b.Issuer,
		"aud":                       &b.Audience,
		"events_supported":          &b.EventsSupported,
		"events_delivered":          &b.EventsDelivered,
		"min_verification_interval": &b.MinVerificationInterval,
		"inactivity_timeout":        &b.InactivityTimeout,
	}); err != nil {
		return err
	}

	b.EventsRequested = events

	return nil
}

type ssfEventTypes []string

func (e *ssfEventTypes) UnmarshalJSON(data []byte) (err error) {
	var values []json.RawMessage

	if err = json.Unmarshal(data, &values); err != nil {
		return err
	}

	if values == nil {
		*e = nil

		return nil
	}

	types := make(ssfEventTypes, 0, len(values))

	for _, value := range values {
		var eventType string

		// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. Each event type must be a string.
		if len(value) == 0 || value[0] != '"' || json.Unmarshal(value, &eventType) != nil {
			continue
		}

		types = append(types, eventType)
	}

	*e = types

	return nil
}

// SSFStreamRequestDelivery is the delivery object of a request body.
type SSFStreamRequestDelivery struct {
	Method              string  `json:"method"`
	EndpointURL         string  `json:"endpoint_url"`
	AuthorizationHeader *string `json:"authorization_header"`
}

// UnmarshalJSON decodes the delivery object. A member is matched by its exact name, and a repeated member name is an
// error (RFC 8259 Section 4).
func (d *SSFStreamRequestDelivery) UnmarshalJSON(data []byte) (err error) {
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON must be parsed safely and consistently. Repeated members are
	// refused and only the listed ones are read.
	return ssfjson.UnmarshalMembers(data, map[string]any{
		"method":               &d.Method,
		"endpoint_url":         &d.EndpointURL,
		"authorization_header": &d.AuthorizationHeader,
	})
}

// MarshalJSON omits the authorization header.
func (d SSFStreamRequestDelivery) MarshalJSON() (data []byte, err error) {
	return json.Marshal(struct {
		Method      string `json:"method"`
		EndpointURL string `json:"endpoint_url,omitempty"`
	}{d.Method, d.EndpointURL})
}

// Format implements [fmt.Formatter], redacting AuthorizationHeader for every verb.
func (d SSFStreamRequestDelivery) Format(f fmt.State, verb rune) {
	// ASVS v5.0.0-16.2.5: Secrets must not be logged. The header is masked when the request is formatted.
	SSFDelivery{Method: d.Method, EndpointURL: d.EndpointURL, AuthorizationHeader: ptrString(d.AuthorizationHeader)}.Format(f, verb)
}

// SSFStreamRequest is the default SSFStreamRequester.
type SSFStreamRequest struct {
	Method   string
	Client   Client
	StreamID string
	Body     *SSFStreamRequestBody
}

// GetMethod returns the HTTP method of the request.
func (r *SSFStreamRequest) GetMethod() (method string) { return r.Method }

// GetClient returns the authenticated client.
func (r *SSFStreamRequest) GetClient() (client Client) { return r.Client }

// GetStreamID returns the stream identifier of the request.
func (r *SSFStreamRequest) GetStreamID() (id string) { return r.StreamID }

// GetBody returns the decoded request body.
func (r *SSFStreamRequest) GetBody() (body *SSFStreamRequestBody) { return r.Body }

// SSFStreamResponse is the default SSFStreamResponder.
type SSFStreamResponse struct {
	StatusCode int
	Body       any
}

// GetStatusCode returns the HTTP status code of the response.
func (r *SSFStreamResponse) GetStatusCode() (code int) { return r.StatusCode }

// GetBody returns the response body.
func (r *SSFStreamResponse) GetBody() (body any) { return r.Body }

// NewSSFStreamRequest authorizes the request and decodes its body. Only GET, POST, PUT, PATCH and DELETE are served; reads need
// 'ssf.read' and writes 'ssf.manage'.
//
// A body is JSON whether or not the request has a Content-Type header, and a Content-Type that is present must be
// 'application/json'. An empty body is a body with no properties, which creates a poll stream (SSF Section 8.1.1.1).
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
func (f *Fosite) NewSSFStreamRequest(ctx context.Context, r *http.Request, session Session) (requester SSFStreamRequester, err error) {
	// ASVS v5.0.0-4.1.4: Only the supported HTTP methods may be used.
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected one of '%s'.", r.Method, ssfStreamAllowedMethods).WithCode(http.StatusMethodNotAllowed))
	}

	var ar AccessRequester

	if ar, _, err = f.authorizeSSFRequest(ctx, r, session, r.Method != http.MethodGet); err != nil {
		return nil, err
	}

	request := &SSFStreamRequest{
		Method:   r.Method,
		Client:   ar.GetClient(),
		StreamID: r.URL.Query().Get(ssfStreamQueryStreamID),
	}

	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
		if request.Body, err = decodeSSFRequestBody[SSFStreamRequestBody](f, ctx, r); err != nil {
			return nil, err
		}
	}

	return request, nil
}

func decodeSSFRequestBody[T any](f *Fosite, ctx context.Context, r *http.Request) (body *T, err error) {
	// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only a JSON body is accepted.
	if r.Header.Get(consts.HeaderContentType) != "" && !hasJSONContentType(r) {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The Content-Type header must be 'application/json' when present."))
	}

	var data []byte

	if data, err = readSSFRequestBody(f, ctx, r); err != nil {
		return nil, err
	}

	if len(data) == 0 {
		return new(T), nil
	}

	return parseSSFRequestBody[T](data)
}

func readSSFRequestBody(f *Fosite, ctx context.Context, r *http.Request) (data []byte, err error) {
	limit := f.getSSFConfig(ctx).MaxRequestBytes

	var large bool

	// ASVS v5.0.0-15.2.2, v5.0.0-2.4.1: Costly work must be bounded. No more than MaxRequestBytes of the body is read.
	if data, large, err = iox.ReadLimited(r.Body, limit); err != nil {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("Unable to read the HTTP body.").WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-2.4.1: Costly work must be bounded. A body over the limit is refused, not truncated.
	if large {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The request body is too large."))
	}

	return data, nil
}

func parseSSFRequestBody[T any](data []byte) (body *T, err error) {
	decoder := json.NewDecoder(bytes.NewReader(data))

	if err = decoder.Decode(&body); err != nil {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("Unable to parse HTTP body, make sure to send a properly formatted JSON request body.").WithWrap(err).WithDebugError(err))
	}

	if body == nil {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The request body must be a JSON object."))
	}

	// ASVS v5.0.0-1.5.3: JSON must be parsed consistently. Data after the value is refused.
	if trailing := decoder.Decode(new(json.RawMessage)); !errors.Is(trailing, io.EOF) {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The request body must contain a single JSON object.").WithWrap(trailing).WithDebugError(trailing))
	}

	return body, nil
}

func (f *Fosite) ssfStreamConfigAndStorage(ctx context.Context) (config *SSFConfig, storage SSFStreamStorage, err error) {
	if config = f.getSSFConfig(ctx); config == nil {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured."))
	}

	var ok bool

	if storage, ok = f.Store.(SSFStreamStorage); !ok {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement SSFStreamStorage."))
	}

	return config, storage, nil
}

// NewSSFStreamResponse creates, reads, lists, updates, replaces or deletes the streams of the requesting client.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
func (f *Fosite) NewSSFStreamResponse(ctx context.Context, requester SSFStreamRequester) (responder SSFStreamResponder, err error) {
	config, storage, err := f.ssfStreamConfigAndStorage(ctx)
	if err != nil {
		return nil, err
	}

	clientID := requester.GetClient().GetID()

	switch requester.GetMethod() {
	case http.MethodPost:
		return f.createSSFStream(ctx, config, storage, requester)
	case http.MethodPut, http.MethodPatch:
		return f.updateSSFStream(ctx, config, storage, requester)
	case http.MethodGet:
		return f.readSSFStreams(ctx, config, storage, clientID, requester.GetStreamID())
	case http.MethodDelete:
		if requester.GetStreamID() == "" {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'stream_id' query parameter is required."))
		}

		if err = storage.DeleteSSFStream(ctx, clientID, requester.GetStreamID()); err != nil {
			return nil, ssfStreamStorageError(err)
		}

		return &SSFStreamResponse{StatusCode: http.StatusNoContent}, nil
	default:
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected one of '%s'.", requester.GetMethod(), ssfStreamAllowedMethods).WithCode(http.StatusMethodNotAllowed))
	}
}

// ssfMethodNotAllowedError is a 405 that names the methods the endpoint serves for the Allow header.
type ssfMethodNotAllowedError struct {
	error

	allow string
}

func (e *ssfMethodNotAllowedError) Unwrap() error { return e.error }

// ssfStreamStorageError gives an unknown stream and another client's stream the same error.
func ssfStreamStorageError(err error) error {
	// ASVS v5.0.0-16.5.1: Error messages must be generic. An unknown stream and one of another client get the same
	// answer.
	if errors.Is(err, ErrNotFound) {
		return errorsx.WithStack(ErrNotFound.WithHint("The stream does not exist."))
	}

	return errorsx.WithStack(ErrorToRFC6749ErrorFallback(err, ErrServerError))
}

func ownedSSFStream(ctx context.Context, storage SSFStreamStorage, clientID, streamID string) (stream *SSFStream, err error) {
	if stream, err = storage.GetSSFStream(ctx, clientID, streamID); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-8.2.2: Access to data must be limited to its owner. A stream of another client is not found, whatever
	// the storage returns.
	if stream == nil || stream.ClientID != clientID {
		return nil, ErrNotFound
	}

	return stream, nil
}

func (f *Fosite) readSSFStreams(ctx context.Context, config *SSFConfig, storage SSFStreamStorage, clientID, streamID string) (responder SSFStreamResponder, err error) {
	if streamID != "" {
		var stream *SSFStream

		if stream, err = ownedSSFStream(ctx, storage, clientID, streamID); err != nil {
			return nil, ssfStreamStorageError(err)
		}

		return &SSFStreamResponse{StatusCode: http.StatusOK, Body: f.currentSSFStream(ctx, config, stream)}, nil
	}

	var streams []*SSFStream

	if streams, err = storage.ListSSFStreams(ctx, clientID); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	// An empty list is '[]', never 'null' (SSF Section 8.1.1.2).
	owned := make([]*SSFStream, 0, len(streams))

	for _, stream := range streams {
		// ASVS v5.0.0-8.2.2: Access to data must be limited to its owner. Only the streams of the client are listed.
		if stream != nil && stream.ClientID == clientID {
			owned = append(owned, f.currentSSFStream(ctx, config, stream))
		}
	}

	return &SSFStreamResponse{StatusCode: http.StatusOK, Body: owned}, nil
}

func (f *Fosite) createSSFStream(ctx context.Context, config *SSFConfig, storage SSFStreamStorage, requester SSFStreamRequester) (responder SSFStreamResponder, err error) {
	client := requester.GetClient()
	body := requester.GetBody()

	if body == nil {
		body = &SSFStreamRequestBody{}
	}

	// Every SET of the stream uses this as 'iss' (SSF Section 4.1.6), an https URL with no query or fragment (SSF Section
	// 8.1.1).
	issuer := f.Config.GetIssuer(ctx)

	if issuer == "" {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured with an issuer."))
	}

	if _, err = SSFConfigurationURL(issuer); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Shared Signals Framework transmitter issuer is invalid: %s.", err.Error()))
	}

	var policy *SSFClientPolicy

	if policy, err = f.resolveSSFClientPolicy(ctx, config, client); err != nil {
		return nil, err
	}

	var streamID string

	if streamID, err = generateSSFStreamID(); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebugError(err))
	}

	var delivery SSFDelivery

	if delivery, err = f.newSSFDelivery(ctx, config, client, policy, streamID, body.Delivery); err != nil {
		return nil, err
	}

	audience := slices.Clone(policy.Audience)

	if slices.Contains(audience, "") {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The stream policy returned an empty audience."))
	}

	if len(audience) == 0 {
		audience = []string{client.GetID()}
	}

	// ASVS v5.0.0-15.3.3: A client must not set fields it does not own. The issuer, the audience and the identifier are
	// those of the server.
	// ASVS v5.0.0-8.2.3: Access to fields must be limited. Only events the policy permits for the client are delivered.
	stream := &SSFStream{
		StreamID:                streamID,
		ClientID:                client.GetID(),
		Issuer:                  issuer,
		Audience:                audience,
		EventsSupported:         slices.Clone(policy.EventsSupported),
		EventsRequested:         slices.Clone(body.EventsRequested),
		EventsDelivered:         ssfIntersect(policy.EventsSupported, body.EventsRequested),
		Delivery:                delivery,
		Description:             ptrString(body.Description),
		Status:                  SSFStreamStatusEnabled,
		MinVerificationInterval: config.minVerificationIntervalSeconds(),
	}

	if err = storage.CreateSSFStream(ctx, stream); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	return &SSFStreamResponse{StatusCode: http.StatusCreated, Body: stream}, nil
}

func ptrString(p *string) (s string) {
	if p == nil {
		return ""
	}

	return *p
}

// updateSSFStream applies a PATCH or PUT. PATCH changes only the Receiver-supplied properties present; PUT replaces
// them all, so a missing one is cleared, and requires 'delivery'. A Transmitter-supplied property that is present must
// equal the stored value before any change; 'aud', 'events_supported' and 'events_delivered' are compared as sets, and
// the 'endpoint_url' of a stream that stays poll is compared too. The stream ID must be in the body. The library
// supplies no 'inactivity_timeout', so a present one never matches.
//
// 'events_supported' and 'events_delivered' are taken from the stream policy only by a PUT or by a PATCH that has
// 'events_requested', and are otherwise not changed (SSF Section 8.1.1.3). 'aud' is never changed (SSF Section 8.1.1).
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.3
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.4
//
//nolint:gocyclo
func (f *Fosite) updateSSFStream(ctx context.Context, config *SSFConfig, storage SSFStreamStorage, requester SSFStreamRequester) (responder SSFStreamResponder, err error) {
	client := requester.GetClient()
	body := requester.GetBody()

	if body == nil {
		body = &SSFStreamRequestBody{}
	}

	replace := requester.GetMethod() == http.MethodPut
	streamID := body.StreamID

	if streamID == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'stream_id' is required in the request body."))
	}

	var stored *SSFStream

	if stored, err = ownedSSFStream(ctx, storage, client.GetID(), streamID); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	stored = f.currentSSFStream(ctx, config, stored)

	var policy *SSFClientPolicy

	if policy, err = f.resolveSSFClientPolicy(ctx, config, client); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.3.3: A client must not set fields it does not own. A property of the transmitter can only be
	// repeated unchanged.
	if err = checkSSFTransmitterProperties(body, stored); err != nil {
		return nil, err
	}

	// The delivery is REQUIRED (SSF Section 8.1.1), and a replace supplies the full set (SSF Section 8.1.1.4).
	if replace && body.Delivery == nil {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'delivery' is required when replacing a stream."))
	}

	updated := *stored

	if replace || body.EventsRequested != nil {
		updated.EventsRequested = slices.Clone(body.EventsRequested)
		updated.EventsSupported = slices.Clone(policy.EventsSupported)
		// ASVS v5.0.0-8.2.3: Access to fields must be limited. The events are limited again to those the policy permits
		// now.
		updated.EventsDelivered = ssfIntersect(policy.EventsSupported, updated.EventsRequested)
	}

	if replace || body.Description != nil {
		updated.Description = ptrString(body.Description)
	}

	if body.Delivery != nil {
		// The poll endpoint URL is Transmitter-supplied (SSF Section 8.1.1.3).
		// ASVS v5.0.0-15.3.3: A client must not set fields it does not own. The poll endpoint is that of the server.
		if stored.Delivery.Method == SSFDeliveryMethodPoll && body.Delivery.Method == SSFDeliveryMethodPoll &&
			body.Delivery.EndpointURL != "" && body.Delivery.EndpointURL != stored.Delivery.EndpointURL {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("A Transmitter-supplied property does not match the stream."))
		}

		var delivery SSFDelivery

		if delivery, err = f.newSSFDelivery(ctx, config, client, policy, streamID, body.Delivery); err != nil {
			return nil, err
		}

		// Deviates from SSF Section 8.1.1.4, where a missing property is deleted: the stored authorization header is
		// kept only when the push endpoint URL is unchanged and the header is absent or null; an empty string clears it.
		// ASVS v5.0.0-14.2.4: Secrets must stay protected. The stored header is not sent to an endpoint which was
		// changed without giving it again.
		if delivery.Method == SSFDeliveryMethodPush && body.Delivery.AuthorizationHeader == nil &&
			stored.Delivery.Method == SSFDeliveryMethodPush && stored.Delivery.EndpointURL == delivery.EndpointURL {
			delivery.AuthorizationHeader = stored.Delivery.AuthorizationHeader
		}

		updated.Delivery = delivery
		// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. A stored delivery method must still be
		// permitted for the client.
	} else if !slices.Contains(policy.DeliveryMethods, stored.Delivery.Method) {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery method is not permitted for the client."))
	} else if err = f.validateSSFStoredDelivery(ctx, config, client, stored.Delivery); err != nil {
		return nil, err
	}

	if err = storage.UpdateSSFStream(ctx, &updated); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	return &SSFStreamResponse{StatusCode: http.StatusOK, Body: &updated}, nil
}

// ReconcileSSFStream applies the current stream policy of the client to its stored stream: 'events_supported' becomes
// the EventsSupported of the policy and 'events_delivered' its intersection with the stored 'events_requested'. The
// stream is stored only when either changes, and the stream as it now stands is returned.
//
// A stream configuration update leaves both properties alone unless it changes 'events_requested' or replaces the
// stream (SSF Section 8.1.1.3), so the application calls this after changing the policy of a client, or its streams
// keep the events of the policy they were created under. The Receiver is not notified and learns of the change by
// reading the stream.
//
// 'aud' cannot be updated (SSF Section 8.1.1), so a changed policy audience needs a new stream. The delivery, the
// status and the Receiver-supplied properties are not changed; a delivery method the policy no longer permits is
// refused at the next update.
//
// An unknown stream and another client's stream give ErrNotFound, and a policy error gives ErrAccessDenied.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.3
func (f *Fosite) ReconcileSSFStream(ctx context.Context, client Client, streamID string) (stream *SSFStream, err error) {
	config, storage, err := f.ssfStreamConfigAndStorage(ctx)
	if err != nil {
		return nil, err
	}

	var stored *SSFStream

	if stored, err = ownedSSFStream(ctx, storage, client.GetID(), streamID); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	var policy *SSFClientPolicy

	if policy, err = f.resolveSSFClientPolicy(ctx, config, client); err != nil {
		return nil, err
	}

	stream = f.currentSSFStream(ctx, config, stored)

	supported := slices.Clone(policy.EventsSupported)
	// ASVS v5.0.0-8.2.3: Access to fields must be limited. Only events the policy permits now are delivered.
	delivered := ssfIntersect(policy.EventsSupported, stream.EventsRequested)

	if slices.Equal(stream.EventsSupported, supported) && slices.Equal(stream.EventsDelivered, delivered) {
		return stream, nil
	}

	stream.EventsSupported, stream.EventsDelivered = supported, delivered

	if err = storage.UpdateSSFStream(ctx, stream); err != nil {
		return nil, ssfStreamStorageError(err)
	}

	return stream, nil
}

// checkSSFTransmitterProperties rejects a present Transmitter-supplied property that differs from the stored stream.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.3
func checkSSFTransmitterProperties(body *SSFStreamRequestBody, stored *SSFStream) (err error) {
	mismatch := errorsx.WithStack(ErrInvalidRequest.WithHint("A Transmitter-supplied property does not match the stream."))

	// ASVS v5.0.0-15.3.3: A client must not set fields it does not own. A value which differs from the stored one is
	// refused.
	if body.Issuer != nil && *body.Issuer != stored.Issuer {
		return mismatch
	}

	if len(body.Audience) != 0 && string(body.Audience) != jsonNull {
		var audience []string

		if err = json.Unmarshal(body.Audience, &audience); err != nil {
			var single string

			if err = json.Unmarshal(body.Audience, &single); err != nil {
				return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'aud' property must be a string or an array of strings."))
			}

			audience = []string{single}
		}

		if !ssfSameSet(audience, stored.Audience) {
			return mismatch
		}
	}

	if body.EventsSupported != nil && !ssfSameSet(body.EventsSupported, stored.EventsSupported) {
		return mismatch
	}

	if body.EventsDelivered != nil && !ssfSameSet(body.EventsDelivered, stored.EventsDelivered) {
		return mismatch
	}

	if body.MinVerificationInterval != nil && *body.MinVerificationInterval != stored.MinVerificationInterval {
		return mismatch
	}

	if body.InactivityTimeout != nil {
		return mismatch
	}

	return nil
}

// ssfSameSet reports whether a and b hold the same values, ignoring order and duplicates.
func ssfSameSet(a, b []string) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}

	for _, v := range b {
		if !slices.Contains(a, v) {
			return false
		}
	}

	return true
}

// resolveSSFClientPolicy returns the policy of the client. A missing policy is a misconfiguration, and a policy error
// denies the request unless it is ErrTemporarilyUnavailable.
func (f *Fosite) resolveSSFClientPolicy(ctx context.Context, config *SSFConfig, client Client) (policy *SSFClientPolicy, err error) {
	// ASVS v5.0.0-16.5.3: Errors must fail closed. No client is permitted when there is no policy.
	if config.Policy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured with a stream policy."))
	}

	if policy, err = config.Policy.SSFStreamPolicy(ctx, client); err != nil {
		if errors.Is(err, ErrTemporarilyUnavailable) {
			return nil, errorsx.WithStack(ErrTemporarilyUnavailable.WithHint("The stream policy of the client is temporarily unavailable.").WithWrap(err).WithDebugError(err))
		}

		// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. A client the policy does not permit is
		// refused.
		return nil, errorsx.WithStack(ErrAccessDenied.WithHint("The client is not permitted to use the stream.").WithWrap(err).WithDebugError(err))
	}

	if policy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The stream policy returned no policy."))
	}

	return policy, nil
}

// newSSFDelivery builds the delivery of a stream from the Receiver-supplied delivery. An absent delivery is poll. The
// poll endpoint URL is Transmitter-supplied and the Receiver value is not used, nor is its authorization header. Both
// endpoint URLs must be https (RFC 8935 Section 5.3, RFC 8936 Section 4.3), and a push endpoint URL must pass the
// SSFEndpointValidator, which must be configured.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.1
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-6.1.2
// See: https://www.rfc-editor.org/rfc/rfc8936.html#section-4.3
func (f *Fosite) newSSFDelivery(ctx context.Context, config *SSFConfig, client Client, policy *SSFClientPolicy, streamID string, in *SSFStreamRequestDelivery) (delivery SSFDelivery, err error) {
	method := SSFDeliveryMethodPoll

	if in != nil {
		method = in.Method
	}

	if method != SSFDeliveryMethodPush && method != SSFDeliveryMethodPoll {
		return SSFDelivery{}, errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery method is not supported."))
	}

	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. The delivery method must be one the policy
	// permits for the client.
	if !slices.Contains(policy.DeliveryMethods, method) {
		return SSFDelivery{}, errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery method is not permitted for the client."))
	}

	if method == SSFDeliveryMethodPoll {
		if config.PollEndpointURL == nil {
			return SSFDelivery{}, errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured with a poll endpoint URL."))
		}

		var endpoint string

		if endpoint, err = config.PollEndpointURL(ctx, streamID); err != nil {
			return SSFDelivery{}, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
		}

		if endpoint == "" {
			return SSFDelivery{}, errorsx.WithStack(ErrServerError.WithDebug("The poll endpoint URL function returned an empty URL."))
		}

		// ASVS v5.0.0-12.2.1: External services must use TLS. The poll endpoint must be an https URL.
		if !isSSFEndpointURL(endpoint) {
			return SSFDelivery{}, errorsx.WithStack(ErrServerError.WithDebug("The poll endpoint URL function returned a URL that is not an absolute https URL."))
		}

		return SSFDelivery{Method: SSFDeliveryMethodPoll, EndpointURL: endpoint}, nil
	}

	if err = validateSSFPushEndpoint(ctx, config, client, in.EndpointURL); err != nil {
		return SSFDelivery{}, err
	}

	// A header value with CR, LF or other control characters can never be sent.
	// ASVS v5.0.0-1.2.1: Data in a header field must be safe for its context. A value which could inject a header is
	// refused.
	if !httpguts.ValidHeaderFieldValue(ptrString(in.AuthorizationHeader)) {
		return SSFDelivery{}, errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery 'authorization_header' is not a valid header value."))
	}

	return SSFDelivery{Method: SSFDeliveryMethodPush, EndpointURL: in.EndpointURL, AuthorizationHeader: ptrString(in.AuthorizationHeader)}, nil
}

func validateSSFPushEndpoint(ctx context.Context, config *SSFConfig, client Client, raw string) (err error) {
	// ASVS v5.0.0-16.5.3, v5.0.0-13.2.4: Errors must fail closed. Push delivery is refused when there is no validator
	// of its endpoints.
	if config.EndpointValidator == nil {
		return errorsx.WithStack(ErrServerError.WithDebug("The Shared Signals Framework transmitter is not configured with an endpoint validator, so push streams cannot be used."))
	}

	// ASVS v5.0.0-12.2.1: External services must use TLS. The push endpoint must be an https URL.
	if !isSSFEndpointURL(raw) {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery 'endpoint_url' must be an absolute https URL."))
	}

	var endpoint *url.URL

	if endpoint, err = url.Parse(raw); err != nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery 'endpoint_url' must be an absolute https URL."))
	}

	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound destinations must be allowlisted. The validator of the application
	// decides which endpoints a client may use.
	if err = config.EndpointValidator.ValidateSSFEndpoint(ctx, client, endpoint); err != nil {
		if rfc, ok := AsRFC6749Error(err); ok {
			if failure, ok := IntrospectionServerFailure(rfc); ok {
				return errorsx.WithStack(failure)
			}
		}

		return errorsx.WithStack(ErrInvalidRequest.WithHint("The delivery 'endpoint_url' is not permitted.").WithWrap(err).WithDebugError(err))
	}

	return nil
}

func isSSFEndpointURL(raw string) (valid bool) {
	endpoint, err := url.Parse(raw)

	// ASVS v5.0.0-12.2.1, v5.0.0-1.2.2: External services must use TLS and only safe URL schemes. The URL must use
	// https, without user information or a fragment.
	return err == nil && endpoint.Scheme == consts.SchemeHTTPS && endpoint.Hostname() != "" && endpoint.User == nil && !strings.Contains(raw, "#")
}

func (f *Fosite) validateSSFStoredDelivery(ctx context.Context, config *SSFConfig, client Client, delivery SSFDelivery) (err error) {
	if delivery.Method == SSFDeliveryMethodPoll {
		return nil
	}

	return validateSSFPushEndpoint(ctx, config, client, delivery.EndpointURL)
}

// ssfIntersect returns the elements of supported that are in requested, without duplicates. It is never nil.
func ssfIntersect(supported, requested []string) (delivered []string) {
	delivered = []string{}

	for _, event := range supported {
		if slices.Contains(requested, event) && !slices.Contains(delivered, event) {
			delivered = append(delivered, event)
		}
	}

	return delivered
}

// generateSSFStreamID returns 128 bits of URL-safe random data.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
func generateSSFStreamID() (id string, err error) {
	b := make([]byte, 16)

	// ASVS v5.0.0-11.5.1: A value which must not be guessed needs at least 128 random bits. The stream identifier has
	// 128.
	if _, err = rand.Read(b); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// WriteSSFStreamResponse writes the stream configuration response with 'Cache-Control: no-store'. A 204 has no body.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.5
func (f *Fosite) WriteSSFStreamResponse(ctx context.Context, rw http.ResponseWriter, requester SSFStreamRequester, responder SSFStreamResponder) {
	f.writeSSFResponse(ctx, rw, responder)
}

func (f *Fosite) writeSSFResponse(ctx context.Context, rw http.ResponseWriter, responder SSFStreamResponder) {
	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. The response is sent with no-store.
	setNoStoreHeaders(rw.Header())

	code := responder.GetStatusCode()

	if code == http.StatusNoContent || responder.GetBody() == nil {
		rw.WriteHeader(code)

		return
	}

	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, code, responder.GetBody())
}

func (f *Fosite) prepareSSFError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error, allow string) (rfc *RFC6749Error, bare bool) {
	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. Errors are sent with no-store as well.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	if ErrorToRFC6749Error(err).StatusCode() < http.StatusInternalServerError && IsBearerCredentialError(err) {
		if rfc, bare = f.writeBearerAuthorizationChallenge(ctx, rw, r, err); bare {
			writeBareAuthorizationChallenge(rw)

			return rfc, true
		}
	} else {
		rfc = ErrorToRFC6749Error(err)
	}

	if rfc.CodeField == http.StatusMethodNotAllowed {
		if methodErr, ok := errors.AsType[*ssfMethodNotAllowedError](err); ok {
			allow = methodErr.allow
		}

		rw.Header().Set(consts.HeaderAllow, allow)
	}

	// ASVS v5.0.0-16.5.1: Error messages must be generic. Debug information is only sent when
	// SendDebugMessagesToClients is set, which is not the default.
	rfc = rfc.WithExposeDebug(f.Config.GetSendDebugMessagesToClients(ctx))

	if r != nil {
		catalog := f.Config.GetMessageCatalog(ctx)

		rfc = rfc.WithLocalizer(catalog, i18n.GetLangFromRequest(catalog, r))
	}

	return rfc, false
}

// WriteSSFError writes an SSF endpoint error with 'Cache-Control: no-store'. A rejected bearer credential is answered
// with the RFC 6750 and RFC 9449 challenge. A request which included no access token is answered with HTTP 401 and the
// challenge alone, without a body or error information (RFC 6750 Section 3.1).
//
// See: https://www.rfc-editor.org/rfc/rfc6750#section-3
// See: https://www.rfc-editor.org/rfc/rfc9449#section-7.1
func (f *Fosite) WriteSSFError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	rfc, bare := f.prepareSSFError(ctx, rw, r, err, ssfStreamAllowedMethods)
	if bare {
		return
	}

	rfc = rfc.WithLegacyFormat(f.Config.GetUseLegacyErrorFormat(ctx))

	f.writeJSON(ctx, rw, rfc.CodeField, rfc)
}
