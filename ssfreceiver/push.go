// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"authelia.com/provider/oauth2"
)

// HandlePush answers a push delivery request of the stream of the record, which the caller looked up from the request
// URL and never from the SET. It always writes the response. The err is for the caller to log, and is not nil when the
// response is a 503, which is the failure that is not a fault of the SET, and when the request is not authorized,
// which is the error of the PushAuthorizer. One matching ErrPushAuthorizerUnavailable is answered with a 503.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-6.1.1
func (r *Receiver) HandlePush(ctx context.Context, rw http.ResponseWriter, request *http.Request, record *StreamRecord) (err error) {
	// RFC 8935 Section 2.1: the SET is delivered with a POST.
	// ASVS v5.0.0-4.1.4: Only supported HTTP methods are accepted. A delivery is a POST.
	if request.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)

		return nil
	}

	if record == nil {
		return writeUnavailable(rw, errPushRecord)
	}

	// RFC 8935 Section 2.3 Figure 4, Section 2.4: a request that is not authorized is an 'authentication_failed'
	// error, and is refused before the body is read. Nothing is authorized to deliver on a stream that is not a push
	// stream, whose Delivery is not of this Receiver.
	// ASVS v5.0.0-8.2.1: Functions are limited to permitted callers. A stream which is polled accepts no push delivery.
	if !isPushDelivery(record) {
		writeSetError(rw, errPushUnauthorized)

		return nil
	}

	// ASVS v5.0.0-8.2.1, v5.0.0-16.5.3: Functions are limited to permitted callers. The delivery is authorized before
	// its body is read, and any error refuses it.
	if err = r.authorizePush(ctx, record, request); err != nil {
		// The authorizer could not decide, so the Transmitter delivers the SET again.
		if errors.Is(err, ErrPushAuthorizerUnavailable) {
			return writeUnavailable(rw, err)
		}

		writeSetError(rw, errPushUnauthorized)

		return err
	}

	// The Transmitter delivers again once the stream is known.
	// ASVS v5.0.0-2.3.1: Steps are taken in order. No delivery is accepted before the creation of the stream is
	// complete.
	if record.State == StreamRecordPending {
		return writeUnavailable(rw, errPushRecordPending)
	}

	// RFC 8935 Section 2.1.
	// ASVS v5.0.0-2.2.1: Input is checked against what is expected. The media type must be that of a SET.
	if !isSETContentType(request.Header) {
		writeSetError(rw, errPushContentType)

		return nil
	}

	var token string

	if token, err = r.readPush(rw, request); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			// ASVS v5.0.0-15.2.2: Resource use is limited. A body which is too large is refused.
			rw.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			writeSetError(rw, errPushBody)
		}

		return nil
	}

	var (
		event *ReceivedEvent
		serr  *SetError
	)

	if event, serr, err = r.validate(ctx, record, token); err != nil {
		return writeUnavailable(rw, err)
	} else if serr != nil {
		writeSetError(rw, serr)

		return nil
	}

	// RFC 8935 Section 2: a SET received before is answered as if it was not.
	if _, serr, err = r.accept(ctx, event); err != nil {
		return writeUnavailable(rw, err)
	} else if serr != nil {
		writeSetError(rw, serr)

		return nil
	}

	writeAccepted(rw)

	return nil
}

// isPushDelivery returns true when the stream of the record is delivered with the RFC 8935 push method, which is also
// the method of a Delivery without one.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-6.1.1
func isPushDelivery(record *StreamRecord) bool {
	return record.Delivery.Method == "" || record.Delivery.Method == oauth2.SSFDeliveryMethodPush
}

// authorizePush returns an error when the request is not authorized to deliver on the stream of the record.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-3
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-6.1.1
func (r *Receiver) authorizePush(ctx context.Context, record *StreamRecord, request *http.Request) (err error) {
	if r.Config.PushAuthorizer != nil {
		return r.Config.PushAuthorizer.AuthorizePush(ctx, record, request)
	}

	// SSF Section 6.1.1: the Transmitter sends the 'authorization_header' of the stream as the Authorization header.
	// DEFAULT MISS ASVS v5.0.0-13.2.1: Backend calls are authenticated with short-term tokens or certificates, not
	// static secrets. Without PushAuthorizer the Transmitter is authenticated by a fixed secret, which RFC 8935 leaves
	// to the parties. It can be rotated with ReplaceStream, or PushAuthorizer can check something stronger.
	values := request.Header.Values("Authorization")

	// ASVS v5.0.0-15.3.7: Duplicate parameters are not ambiguous. Exactly one Authorization header is accepted.
	if len(values) != 1 {
		return errPushSecret
	}

	// The digests are compared so the time taken does not depend on the length of a secret.
	have := sha256.Sum256([]byte(values[0]))

	// SSF Sections 8.1.1.3 and 8.1.1.4: while a change of the secret is pending the Transmitter may send either.
	// Both are compared whatever the first comparison gives, and one that is empty authorizes no request.
	authorized := 0

	for _, secret := range []string{record.Delivery.AuthorizationHeader, record.PendingAuthorizationHeader} {
		// ASVS v5.0.0-16.5.3: Failures do not fail open. An empty secret never matches, so a record without a secret
		// accepts nothing.
		if secret == "" {
			continue
		}

		expected := sha256.Sum256([]byte(secret))

		// ASVS v5.0.0-11.2.4: Secrets are compared in constant time. The digests have equal length and both secrets are
		// always compared.
		authorized |= subtle.ConstantTimeCompare(have[:], expected[:])
	}

	if authorized != 1 {
		return errPushSecret
	}

	return nil
}

// readPush returns the body of the request, or an [http.MaxBytesError] when it is larger than Config.MaxRequestBytes.
func (r *Receiver) readPush(rw http.ResponseWriter, request *http.Request) (token string, err error) {
	limit := r.maxRequestBytes()

	// ASVS v5.0.0-15.2.2: Resource use is limited. A body declared too large is refused before it is read.
	if request.ContentLength > limit {
		return "", &http.MaxBytesError{Limit: limit}
	}

	var body []byte

	// ASVS v5.0.0-15.2.2: Resource use is limited. The body is read up to MaxRequestBytes.
	if body, err = io.ReadAll(http.MaxBytesReader(rw, request.Body, limit)); err != nil {
		return "", fmt.Errorf("ssfreceiver: the push delivery request body could not be read: %w", err)
	}

	return string(body), nil
}

func (r *Receiver) maxRequestBytes() (limit int64) {
	if r.Config.MaxRequestBytes > 0 {
		return r.Config.MaxRequestBytes
	}

	return DefaultMaxRequestBytes
}

// isSETContentType returns true when the one Content-Type of the request is 'application/secevent+jwt'.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2.1
func isSETContentType(header http.Header) bool {
	values := header.Values("Content-Type")

	// ASVS v5.0.0-15.3.7: Duplicate parameters are not ambiguous. Exactly one Content-Type header is accepted.
	if len(values) != 1 {
		return false
	}

	mediaType, _, err := mime.ParseMediaType(values[0])

	return err == nil && strings.EqualFold(mediaType, mediaTypeSET)
}

// writeAccepted writes the response to a SET that is acknowledged.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2.2
func writeAccepted(rw http.ResponseWriter) {
	rw.WriteHeader(http.StatusAccepted)
}

// writeSetError writes the response to a SET that is refused.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2.3
func writeSetError(rw http.ResponseWriter, serr *SetError) {
	// ASVS v5.0.0-1.2.3: Output is encoded for JSON. The error is built by the JSON encoder.
	data, err := json.Marshal(oauth2.SSFPollSetError{Err: serr.Code, Description: serr.Description})
	if err != nil {
		rw.WriteHeader(http.StatusInternalServerError)

		return
	}

	// ASVS v5.0.0-4.1.1: A response with a body has the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set("Content-Type", mediaTypeJSON)
	rw.Header().Set("Content-Language", "en")
	rw.WriteHeader(http.StatusBadRequest)

	_, _ = rw.Write(data)
}

// writeUnavailable writes the response to a failure that is not a fault of the SET, so the Transmitter delivers the SET
// again, and returns the cause.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2
func writeUnavailable(rw http.ResponseWriter, cause error) (err error) {
	// ASVS v5.0.0-16.5.1: The sender receives a generic message. The cause is returned to the application and only a
	// 503 is sent.
	rw.WriteHeader(http.StatusServiceUnavailable)

	return cause
}
