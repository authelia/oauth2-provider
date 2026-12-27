// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"authelia.com/provider/oauth2/x/errorsx"
)

// RequestMaxLength returns the maximum length of a request from config when it implements P with a positive value, and
// fallback otherwise.
func RequestMaxLength[P any](ctx context.Context, config any, get func(provider P, ctx context.Context) int, fallback int) (maximum int) {
	if provider, ok := config.(P); ok {
		maximum = get(provider, ctx)
	}

	return positiveOr(maximum, fallback)
}

// RequestObjectMaxLength returns the maximum length of a Request Object from config when it implements
// RequestObjectMaxLengthProvider with a positive value, and the default otherwise.
func RequestObjectMaxLength(ctx context.Context, config any) (maximum int) {
	if provider, ok := config.(RequestObjectMaxLengthProvider); ok {
		maximum = provider.GetRequestObjectMaxLength(ctx)
	}

	return positiveOr(maximum, defaultRequestObjectMaxLength)
}

// ParseRequestFormOption configures ParseRequestForm.
type ParseRequestFormOption func(opts *parseRequestFormOptions)

type parseRequestFormOptions struct {
	disableQueryEncodingValidation bool
	strictQueryEncodingValidation  bool
}

func (o *parseRequestFormOptions) validateQuery(query string) (err error) {
	switch {
	case o.strictQueryEncodingValidation:
		return validateQueryFormEncoding(query)
	case o.disableQueryEncodingValidation:
		return nil
	default:
		return validateQueryEncoding(query, queryCharacters, hintQueryEncoding)
	}
}

// WithDisableRequestQueryEncodingValidation makes ParseRequestForm accept a query with characters which must be
// percent-encoded when disable is true, see Config.DisableRequestQueryEncodingValidation.
func WithDisableRequestQueryEncodingValidation(disable bool) ParseRequestFormOption {
	return func(opts *parseRequestFormOptions) {
		opts.disableQueryEncodingValidation = disable
	}
}

// WithEnforceStrictRequestQueryEncodingValidation makes ParseRequestForm refuse a query which is not encoded in the
// format RFC 6749 requires when enforce is true, see Config.EnforceStrictRequestQueryEncodingValidation. It takes
// precedence over WithDisableRequestQueryEncodingValidation.
func WithEnforceStrictRequestQueryEncodingValidation(enforce bool) ParseRequestFormOption {
	return func(opts *parseRequestFormOptions) {
		opts.strictQueryEncodingValidation = enforce
	}
}

// IsRequestQueryEncodingValidationDisabled returns true if config implements
// DisableRequestQueryEncodingValidationProvider and disables the validation.
func IsRequestQueryEncodingValidationDisabled(ctx context.Context, config any) (disabled bool) {
	provider, ok := config.(DisableRequestQueryEncodingValidationProvider)

	return ok && provider.GetDisableRequestQueryEncodingValidation(ctx)
}

// IsStrictRequestQueryEncodingValidationEnforced returns true if config implements
// EnforceStrictRequestQueryEncodingValidationProvider and enforces the validation.
func IsStrictRequestQueryEncodingValidationEnforced(ctx context.Context, config any) (enforced bool) {
	provider, ok := config.(EnforceStrictRequestQueryEncodingValidationProvider)

	return ok && provider.GetEnforceStrictRequestQueryEncodingValidation(ctx)
}

func (f *Fosite) parseRequestForm(ctx context.Context, r *http.Request, maximum, code int) (err error) {
	return ParseRequestForm(r, maximum, code,
		WithDisableRequestQueryEncodingValidation(IsRequestQueryEncodingValidationDisabled(ctx, f.Config)),
		WithEnforceStrictRequestQueryEncodingValidation(IsStrictRequestQueryEncodingValidationEnforced(ctx, f.Config)),
	)
}

// ParseRequestForm parses the form of the request, and refuses one whose query and form body are together longer than
// maximum with ErrInvalidRequest and the status code. The two are counted together as the parameters of both are used.
// The body is parsed for a POST, PUT or PATCH request, and no more of it than the limit is read, by a later read of it
// included. The body of a request which was parsed before is measured by its decoded parameters, as its encoded length
// is no longer known.
//
// A request whose query has a character which must be percent-encoded, or a percent sign which does not begin a
// percent-encoded octet, is refused with ErrInvalidRequest unless WithDisableRequestQueryEncodingValidation disables it.
// WithEnforceStrictRequestQueryEncodingValidation refuses more. The query is checked if it was parsed before too.
//
// See: https://www.rfc-editor.org/rfc/rfc3986#section-3.4
func ParseRequestForm(r *http.Request, maximum, code int, opts ...ParseRequestFormOption) (err error) {
	options := &parseRequestFormOptions{}

	for _, opt := range opts {
		opt(options)
	}

	remaining := maximum

	if r.URL != nil {
		remaining -= len(r.URL.RawQuery)
	}

	// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; a query over the limit is refused before the body
	// is read.
	if remaining < 0 {
		return errRequestTooLong(r, maximum, code)
	}

	if r.URL != nil {
		// ASVS v5.0.0-1.1.1, v5.0.0-2.2.1: input must be decoded once and match its expected structure; the encoding of
		// the raw query is validated before it is parsed unless DisableRequestQueryEncodingValidation is set, which is
		// not the default.
		if err = options.validateQuery(r.URL.RawQuery); err != nil {
			return err
		}
	}

	if r.PostForm == nil && r.Body != nil {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; no more of the body is read than the query
			// left of the limit.
			r.Body = http.MaxBytesReader(nil, r.Body, int64(remaining))
		default:
			r.PostForm = url.Values{}
		}
	}

	if err = r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return errRequestTooLong(r, maximum, code)
		}

		return errorsx.WithStack(ErrInvalidRequest.WithHint("Unable to parse HTTP body, make sure to send a properly formatted form request body.").WithWrap(err).WithDebugError(err))
	}

	for key, values := range r.PostForm {
		for _, value := range values {
			remaining -= len(key) + len(value)
		}
	}

	// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; the limit also applies to a form that was parsed
	// before this function was called.
	if remaining < 0 {
		return errRequestTooLong(r, maximum, code)
	}

	return nil
}

func errRequestTooLong(r *http.Request, maximum, code int) error {
	err := ErrInvalidRequest.WithHint("The request query, body, or combined size was too large.").WithCode(code)

	size := max(r.ContentLength, 0)

	if r.URL != nil {
		size += int64(len(r.URL.RawQuery))
	}

	if size <= int64(maximum) {
		return errorsx.WithStack(err.WithDebugf("The request for this endpoint is limited to %d bytes however it had a larger size which is not known.", maximum))
	}

	return errorsx.WithStack(err.WithDebugf("The request for this endpoint is limited to %d bytes however it had a size of %d bytes.", maximum, size))
}

// validateQueryFormEncoding returns ErrInvalidRequest for a query which is not in the 'application/x-www-form-urlencoded'
// format, or whose names and values are not UTF-8. A space can be '%20' as well as '+', as it is in the examples of OpenID
// Connect Core 1.0.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-B
func validateQueryFormEncoding(query string) (err error) {
	if err = validateQueryEncoding(query, queryFormCharacters, hintQueryFormEncoding); err != nil {
		return err
	}

	// ASVS v5.0.0-1.5.3: input must be parsed with a consistent character encoding; a query that is not UTF-8 is
	// refused when EnforceStrictRequestQueryEncodingValidation is set, which is not the default.
	if decoded, uerr := url.QueryUnescape(query); uerr != nil || !utf8.ValidString(decoded) {
		return errorsx.WithStack(ErrInvalidRequest.WithHint(hintQueryFormEncoding).WithDebug("The query has a name or a value which is not UTF-8."))
	}

	return nil
}

// validateQueryEncoding returns ErrInvalidRequest with the hint for a query which has a character other than letters,
// digits, the given characters and percent-encoded octets. The parser of the standard library accepts most of the
// characters which the grammar of RFC 3986 does not have.
//
// See: https://www.rfc-editor.org/rfc/rfc3986#section-3.4
func validateQueryEncoding(query, characters, hint string) (err error) {
	// ASVS v5.0.0-2.2.1: input must be validated against an allowlist; a query byte that is neither a permitted
	// character nor a valid percent-encoded octet is refused.
	for i := 0; i < len(query); i++ {
		switch c := query[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', strings.IndexByte(characters, c) >= 0:
		case c == '%' && i+2 < len(query) && isHexDigit(query[i+1]) && isHexDigit(query[i+2]):
			i += 2
		case c == '%':
			return errorsx.WithStack(ErrInvalidRequest.WithHint(hint).WithDebugf("The percent sign at offset %d of the query is not followed by two hexadecimal digits.", i))
		default:
			return errorsx.WithStack(ErrInvalidRequest.WithHint(hint).WithDebugf("The byte 0x%02X at offset %d of the query must be percent-encoded.", c, i))
		}
	}

	return nil
}

func isHexDigit(c byte) (ok bool) {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
