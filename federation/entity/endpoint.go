// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2/federation"
)

type exchange struct {
	entity *Entity
	rw     http.ResponseWriter
	r      *http.Request
	values url.Values
	parsed bool
	err    error
	caller string
}

func (e *Entity) receive(rw http.ResponseWriter, r *http.Request, name, endpoint string, methods ...string) (x *exchange) {
	x = &exchange{entity: e, rw: rw, r: r}

	accepted, posts := e.accepts(endpoint), slices.Contains(methods, http.MethodPost)

	if accepted.assertion && !posts {
		methods = append(slices.Clone(methods), http.MethodPost)
	}

	// ASVS v5.0.0-4.1.4: Only the HTTP methods which are supported can be used. Every other method is answered with the
	// status code 405.
	if slices.Contains(methods, r.Method) || (r.Method == http.MethodHead && slices.Contains(methods, http.MethodGet)) {
		if endpoint == "" || x.authenticate(accepted, posts) {
			return x
		}

		return nil
	}

	allowed := make([]string, 0, len(methods)+1)

	for _, method := range methods {
		if allowed = append(allowed, method); method == http.MethodGet {
			allowed = append(allowed, http.MethodHead)
		}
	}

	refused := federation.ErrInvalidRequest.WithDescription("The %s is requested with the HTTP %s method.", name, strings.Join(methods, " or "))
	refused.Status = http.StatusMethodNotAllowed

	rw.Header().Set(headerAllow, strings.Join(allowed, ", "))

	x.refuse(refused)

	return nil
}

func (x *exchange) form() (encoded string, err error) {
	// ASVS v5.0.0-15.3.7: HTTP parameter pollution is prevented. The parameters of a POST request come from its body
	// alone and those of any other request from its query alone.
	if x.r.Method != http.MethodPost {
		return x.r.URL.RawQuery, nil
	}

	// ASVS v5.0.0-2.2.1: Input is validated against its expected structure. A body with another content type than a
	// form is refused and is not guessed.
	if mediaType, _, failed := mime.ParseMediaType(x.r.Header.Get(headerContentType)); failed != nil || mediaType != mediaTypeForm {
		return "", federation.ErrInvalidRequest.WithDescription("The content type of the request is not %s.", mediaTypeForm)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. No more than one byte
	// beyond the limit is read, and a larger body is refused.
	body, err := io.ReadAll(io.LimitReader(x.r.Body, maxFormBytes+1))

	switch {
	case err != nil:
		return "", federation.ErrInvalidRequest.WithDescription("The body of the request could not be read.")
	case len(body) > maxFormBytes:
		refused := federation.ErrInvalidRequest.WithDescription("The body of the request is larger than %d bytes.", maxFormBytes)
		refused.Status = http.StatusRequestEntityTooLarge

		return "", refused
	}

	return string(body), nil
}

func (x *exchange) parameters(name string) (values []string, err error) {
	if !x.parsed {
		var encoded string

		x.parsed = true

		if encoded, x.err = x.form(); x.err == nil {
			if x.values, err = url.ParseQuery(encoded); err != nil {
				x.err = federation.ErrInvalidRequest.WithDescription("The parameters of the request are not encoded in the %s format.", mediaTypeForm)
			}
		}
	}

	if x.err != nil {
		return nil, x.err
	}

	return x.values[name], nil
}

func (x *exchange) parameter(name string) (value string, present bool, err error) {
	var values []string

	if values, err = x.parameters(name); err != nil {
		return "", false, err
	}

	switch len(values) {
	case 0:
		return "", false, nil
	case 1:
		return values[0], true, nil
	// ASVS v5.0.0-15.3.7: HTTP parameter pollution is prevented. A parameter which is in the request more than once is
	// refused.
	default:
		return "", false, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is in the request more than once.", name)
	}
}

func (x *exchange) boolean(name string) (value, present bool, err error) {
	var literal string

	if literal, present, err = x.parameter(name); err != nil || !present {
		return false, false, err
	}

	// ASVS v5.0.0-2.2.1: Input is validated against an allowlist of values. A boolean is 'true' or 'false' and nothing
	// else.
	switch literal {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	default:
		return false, false, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is not 'true' or 'false'.", name)
	}
}

func (x *exchange) refuse(err error) {
	refused, ok := errors.AsType[*federation.Error](err)
	// ASVS v5.0.0-16.5.1: A generic message is returned for an unexpected error. The cause is given to Config.OnError
	// alone, and the client receives a fixed error.
	if !ok || refused == nil || refused.Status == 0 || refused.Status >= http.StatusInternalServerError {
		if _, ended := errors.AsType[*endedError](err); !ended {
			x.entity.report(x.r.Context(), err)
		}

		if refused != nil && refused.Code == federation.ErrTemporarilyUnavailable.Code {
			refused = federation.ErrTemporarilyUnavailable
		} else {
			refused = federation.ErrServerError
		}
	}

	// ASVS v5.0.0-14.3.2: Sensitive data is not cached. Every error response has 'no-store'.
	x.rw.Header().Set(headerCacheControl, cacheControlNoStore)

	federation.WriteError(x.rw, refused)
}

func (x *exchange) answer(mediaType, cacheControl, body string) {
	header := x.rw.Header()

	// ASVS v5.0.0-14.3.2, v5.0.0-14.2.2: Sensitive data is cached neither in browsers nor in server components. A
	// response to an authenticated client always has 'no-store'.
	if x.caller != "" {
		cacheControl = cacheControlNoStore
	}

	// ASVS v5.0.0-4.1.1: A response has the Content-Type of its content. Each endpoint sets the media type of its JWT,
	// or application/json.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	header.Set(headerContentType, mediaType)
	header.Set(headerContentLength, strconv.Itoa(len(body)))
	header.Set(headerCacheControl, cacheControl)

	x.rw.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(x.rw, body) //nolint:gosec // G705: a JWT or JSON which is written with its content type, not HTML.
}

func (e *Entity) cacheControl() (value string) {
	return cacheControlMaxAge + strconv.FormatInt(int64(min(answerMaxAge, e.config.Lifespan/10)/time.Second), 10)
}

type endedError struct {
	cause error
}

func (e *endedError) Error() (message string) {
	return "entity: the request ended: " + e.cause.Error()
}

func (e *endedError) Unwrap() (cause error) {
	return e.cause
}

func ended(ctx context.Context) (err error) {
	switch {
	case ctx.Err() == nil:
		return nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fault("the request reached its deadline: %w", context.Cause(ctx))
	}

	return federation.ErrServerError.WithCause(&endedError{context.Cause(ctx)})
}
