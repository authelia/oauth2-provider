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

const (
	headerAllow         = "Allow"
	headerCacheControl  = "Cache-Control"
	headerContentType   = "Content-Type"
	headerContentLength = "Content-Length"

	cacheControlNoStore = "no-store"
	cacheControlMaxAge  = "max-age="

	mediaTypeJSON = "application/json"
	mediaTypeForm = "application/x-www-form-urlencoded"

	maxFormBytes = 131072

	answerMaxAge = 60 * time.Second
)

const (
	parameterSubject       = "sub"
	parameterEntityType    = "entity_type"
	parameterIntermediate  = "intermediate"
	parameterTrustMarked   = "trust_marked"
	parameterTrustMarkType = "trust_mark_type"
)

const (
	nameConfigurationEndpoint = "Entity Configuration"
	nameFetchEndpoint         = "Subordinate Statement"
	nameListEndpoint          = "Subordinate listing"
	nameHistoricalEndpoint    = "historical keys response"
	nameSignedJWKSEndpoint    = "signed JWK Set"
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
	if x.r.Method != http.MethodPost {
		return x.r.URL.RawQuery, nil
	}

	if mediaType, _, failed := mime.ParseMediaType(x.r.Header.Get(headerContentType)); failed != nil || mediaType != mediaTypeForm {
		return "", federation.ErrInvalidRequest.WithDescription("The content type of the request is not %s.", mediaTypeForm)
	}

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
	default:
		return "", false, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is in the request more than once.", name)
	}
}

func (x *exchange) boolean(name string) (value, present bool, err error) {
	var literal string

	if literal, present, err = x.parameter(name); err != nil || !present {
		return false, false, err
	}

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
	var (
		refused *federation.Error
		ended   *endedError
	)

	if !errors.As(err, &refused) || refused == nil || refused.Status == 0 || refused.Status >= http.StatusInternalServerError {
		if !errors.As(err, &ended) {
			x.entity.report(x.r.Context(), err)
		}

		if refused != nil && refused.Code == federation.ErrTemporarilyUnavailable.Code {
			refused = federation.ErrTemporarilyUnavailable
		} else {
			refused = federation.ErrServerError
		}
	}

	x.rw.Header().Set(headerCacheControl, cacheControlNoStore)

	federation.WriteError(x.rw, refused)
}

func (x *exchange) answer(mediaType, cacheControl, body string) {
	header := x.rw.Header()

	if x.caller != "" {
		cacheControl = cacheControlNoStore
	}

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
