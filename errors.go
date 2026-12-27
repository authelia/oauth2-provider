// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	stderr "errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"
	"golang.org/x/text/language"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/x/errorsx"
)

type (
	// RFC6749Error is an OAuth 2.0 error response with its description, hint, debug information, and HTTP status code.
	RFC6749Error struct {
		ErrorField       string
		DescriptionField string
		HintField        string
		CodeField        int
		DebugField       string
		ScopeField       string `json:"-"`

		cause           error
		extra           map[string]any
		useLegacyFormat bool
		exposeDebug     bool
		challenge       string
		allow           string
		dpopNonce       bool

		// attestationChallenge is written in the OAuth-Client-Attestation-Challenge header.
		attestationChallenge string

		// Fields for globalization.
		hintIDField string
		hintArgs    []any
		catalog     i18n.MessageCatalog
		lang        language.Tag
	}
)

// AsRFC6749Error returns the first RFC6749Error in the chain of err, whether it is held as a pointer or a value. A value
// is returned as a pointer to a copy.
func AsRFC6749Error(err error) (rfc *RFC6749Error, ok bool) {
	if custom, isCustom := err.(interface{ As(target any) bool }); isCustom { //nolint:errorlint
		if custom.As(&rfc) && rfc != nil {
			return rfc, true
		}
	}

	switch e := err.(type) { //nolint:errorlint
	case nil:
		return nil, false
	case *RFC6749Error:
		return e, e != nil
	case RFC6749Error:
		return &e, true
	case interface{ Unwrap() []error }:
		for _, wrapped := range e.Unwrap() {
			if rfc, ok = AsRFC6749Error(wrapped); ok {
				return rfc, true
			}
		}

		return nil, false
	case interface{ Unwrap() error }:
		return AsRFC6749Error(e.Unwrap())
	default:
		return nil, false
	}
}

// IsOutermostError reports whether the outermost error in the chain of err is the sentinel. For a sentinel which is an
// RFC6749Error the outermost RFC6749Error in the chain, as AsRFC6749Error finds it, must have the error name and
// status code of the sentinel, so an error which wraps the sentinel in an RFC6749Error of another name or status, such
// as a failure of the server reported while looking a record up, does not match. Sentinels which share both the error
// name and the status code, such as ErrTokenExpired and ErrInvalidToken, can not be told apart. For any other
// sentinel, such as ErrSerializationFailure, the chain must hold the sentinel and the first RFC6749Error found in
// the chain, if there is one, must not have a 5xx or the 429 status.
func IsOutermostError(err error, sentinel error) bool {
	if err == nil || sentinel == nil {
		return false
	}

	rfc, ok := AsRFC6749Error(err)

	if expected, isRFC := AsRFC6749Error(sentinel); isRFC {
		return ok && rfc.ErrorField == expected.ErrorField && rfc.CodeField == expected.CodeField
	}

	if !errors.Is(err, sentinel) {
		return false
	}

	return !ok || (rfc.CodeField < http.StatusInternalServerError && rfc.CodeField != http.StatusTooManyRequests)
}

// ServerFailureError returns the error to answer a failure which is not a rejection of the request with: the failure
// IntrospectionServerFailure reports, so that an RFC6749Error with a 5xx or the 429 status is answered as it is, and
// otherwise ErrServerError wrapping the error. It adds no stack.
func ServerFailureError(err error) error {
	if failure, ok := IntrospectionServerFailure(err); ok {
		return failure
	}

	return ErrServerError.WithWrap(err).WithDebugError(err)
}

func isServerFailure(err error) bool {
	_, ok := IntrospectionServerFailure(err)

	return ok
}

// ErrorToRFC6749Error returns the first RFC6749Error in the chain of err, as AsRFC6749Error does, otherwise it returns
// a synthetic RFC6749Error with the 'unknown_error' code and a 500 status, preserving the original err as the cause and
// debug message.
func ErrorToRFC6749Error(err error) *RFC6749Error {
	if e, ok := AsRFC6749Error(err); ok {
		return e
	}

	return &RFC6749Error{
		ErrorField:       errUnknownErrorName,
		DescriptionField: "The error is unrecognizable",
		DebugField:       err.Error(),
		CodeField:        http.StatusInternalServerError,
		cause:            err,
	}
}

// StackTrace returns the error's stack trace.
func (e *RFC6749Error) StackTrace() (trace errors.StackTrace) {
	if e.cause == e || e.cause == nil {
		return
	}

	if st := errorsx.StackTracer(nil); stderr.As(e.cause, &st) {
		trace = st.StackTrace()
	}

	return
}

// Unwrap returns the underlying cause of the error to support [errors.Is] and [errors.As] traversal.
func (e RFC6749Error) Unwrap() error {
	return e.cause
}

// Wrap records err as the underlying cause of the receiver in place. Use WithWrap to keep the receiver immutable.
func (e *RFC6749Error) Wrap(err error) {
	e.cause = err
}

// WithWrap returns a copy of the receiver with cause recorded as the underlying error.
func (e RFC6749Error) WithWrap(cause error) *RFC6749Error {
	e.cause = cause

	return &e
}

// WithLegacyFormat returns a copy of the receiver configured to emit the legacy JSON error format (with separate
// 'error_hint', 'error_debug' and 'status_code' fields) when set to true.
func (e RFC6749Error) WithLegacyFormat(useLegacyFormat bool) *RFC6749Error {
	e.useLegacyFormat = useLegacyFormat
	return &e
}

// WithTrace attaches a stack trace for err to the error chain. If no stack tracer is present in the existing cause, the
// error is wrapped with one before being recorded.
func (e *RFC6749Error) WithTrace(err error) *RFC6749Error {
	if st := errorsx.StackTracer(nil); !stderr.As(e.cause, &st) {
		e.Wrap(errorsx.WithStack(err))
	} else {
		e.Wrap(err)
	}

	return e
}

// Is reports whether err is equivalent to the receiver. Two RFC6749Errors are considered equal when their ErrorField
// and CodeField match, supporting use with [errors.Is].
func (e RFC6749Error) Is(err error) bool {
	switch te := err.(type) {
	case RFC6749Error:
		if te.IsEmpty() {
			return true
		}

		return e.ErrorField == te.ErrorField &&
			e.CodeField == te.CodeField
	case *RFC6749Error:
		if te.IsEmpty() {
			return true
		}

		return e.ErrorField == te.ErrorField &&
			e.CodeField == te.CodeField
	}

	return false
}

// IsEmpty returns true if the error is an empty error.
func (e RFC6749Error) IsEmpty() bool {
	return e.ErrorField == "" && e.DescriptionField == "" && e.HintField == "" && e.DebugField == "" && e.CodeField == 0 && e.cause == nil
}

// Status returns the HTTP status text corresponding to CodeField.
func (e *RFC6749Error) Status() string {
	return http.StatusText(e.CodeField)
}

// Error implements the builtin error interface and returns the RFC 6749 error code (e.g. 'invalid_request').
func (e RFC6749Error) Error() string {
	return e.ErrorField
}

// RequestID satisfies the errorsx.RequestIDCarrier interface and always returns the empty string for RFC6749Errors.
func (e *RFC6749Error) RequestID() string {
	return ""
}

// Reason satisfies the errorsx.ReasonCarrier interface and returns the hint field as the human readable reason.
func (e *RFC6749Error) Reason() string {
	return e.HintField
}

// Details satisfies the errorsx.DetailsCarrier interface; RFC6749Errors carry no structured details so nil is returned.
func (e *RFC6749Error) Details() map[string]any {
	return nil
}

// StatusCode returns the HTTP status code associated with the error.
func (e *RFC6749Error) StatusCode() int {
	return e.CodeField
}

// Cause returns the underlying error that produced this one, equivalent to [errors.Unwrap].
func (e *RFC6749Error) Cause() error {
	return e.cause
}

// WithHintf returns a copy of the receiver with the hint set to the formatted string. The first call also records the
// unformatted hint as the translation ID so future calls to WithLocalizer can localize the message.
func (e *RFC6749Error) WithHintf(hint string, args ...any) *RFC6749Error {
	err := *e
	if err.hintIDField == "" {
		err.hintIDField = hint
	}

	err.hintArgs = args
	err.HintField = fmt.Sprintf(hint, args...)

	return &err
}

// WithHint returns a copy of the receiver with the hint set to the supplied static string. The first call also records
// the hint as the translation ID so future calls to WithLocalizer can localize the message.
func (e *RFC6749Error) WithHint(hint string) *RFC6749Error {
	err := *e
	if err.hintIDField == "" {
		err.hintIDField = hint
	}

	err.HintField = hint

	return &err
}

// WithHintIDOrDefaultf accepts the ID of the hint message.
func (e *RFC6749Error) WithHintIDOrDefaultf(id string, def string, args ...any) *RFC6749Error {
	err := *e
	err.hintIDField = id
	err.hintArgs = args
	err.HintField = fmt.Sprintf(def, args...)

	return &err
}

// WithHintTranslationID accepts the ID of the hint message and should be paired with
// WithHint and WithHintf to add a default message and vaargs.
func (e *RFC6749Error) WithHintTranslationID(id string) *RFC6749Error {
	err := *e
	err.hintIDField = id

	return &err
}

// Debug returns the debug message attached to the error. The value is only ever exposed to clients when
// WithExposeDebug(true) has been set on the error.
func (e *RFC6749Error) Debug() string {
	return e.DebugField
}

// WithDebug returns a copy of the receiver with the debug message set. Debug information is only ever sent to clients
// when WithExposeDebug(true) is configured.
func (e *RFC6749Error) WithDebug(debug string) *RFC6749Error {
	err := *e
	err.DebugField = debug

	return &err
}

// WithDebugError returns a copy of the receiver whose debug message is derived from the given error's debug-rendered
// description. The receiver is returned unchanged when debug is nil.
func (e *RFC6749Error) WithDebugError(debug error) *RFC6749Error {
	if debug == nil {
		return e
	}

	return e.WithDebug(ErrorToDebugRFC6749Error(debug).Error())
}

// WithDebugf returns a copy of the receiver with the debug message set to the formatted string.
func (e *RFC6749Error) WithDebugf(debug string, args ...any) *RFC6749Error {
	return e.WithDebug(fmt.Sprintf(debug, args...))
}

// WithDescription returns a copy of the receiver with its top-level description overwritten. The description is the
// human-readable text returned in the 'error_description' field of the response payload.
func (e *RFC6749Error) WithDescription(description string) *RFC6749Error {
	err := *e
	err.DescriptionField = description

	return &err
}

// WithCode returns a copy of the receiver with the HTTP status code replaced, as the same error code carries a
// different status depending on where it is reported. The receiver is never mutated, as it may be the package-level
// variable.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-5
// See: https://www.rfc-editor.org/rfc/rfc9449#section-7.1
func (e *RFC6749Error) WithCode(code int) *RFC6749Error {
	err := *e
	err.CodeField = code

	return &err
}

// WithDPoPNonce returns a copy of the receiver which the token endpoint answers with a fresh nonce in the DPoP-Nonce
// header when DPoP is enabled, as it does for the 'use_dpop_nonce' error. It is for an answer to a request whose DPoP
// proof carries no nonce the client can continue with, which is not itself refused for that.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8.2
func (e *RFC6749Error) WithDPoPNonce() *RFC6749Error {
	err := *e
	err.dpopNonce = true

	return &err
}

// withAttestationChallenge returns a copy of the receiver written with the challenge in the
// OAuth-Client-Attestation-Challenge header. Attestation-Based Client Authentication draft 12 Section 6.1.
func (e *RFC6749Error) withAttestationChallenge(challenge string) *RFC6749Error {
	err := *e
	err.attestationChallenge = challenge

	return &err
}

func (e *RFC6749Error) withAllow(methods ...string) *RFC6749Error {
	err := *e
	err.allow = strings.Join(methods, ", ")

	return &err
}

// WithExtra returns a copy of the receiver with an additional member for the JSON encoded error response, such as the
// 'max_age' and 'acr_values' members of an insufficient_user_authentication error. A member cannot replace one the
// error response already defines.
func (e *RFC6749Error) WithExtra(key string, value any) *RFC6749Error {
	err := *e
	err.extra = make(map[string]any, len(e.extra)+1)

	maps.Copy(err.extra, e.extra)

	err.extra[key] = value

	return &err
}

// WithLocalizer returns a copy of the receiver bound to the given message catalog and language tag so descriptions and
// hints are translated when serialized.
func (e *RFC6749Error) WithLocalizer(catalog i18n.MessageCatalog, lang language.Tag) *RFC6749Error {
	err := *e
	err.catalog = catalog
	err.lang = lang

	return &err
}

// Sanitize strips the debug field
//
// Deprecated: Use WithExposeDebug instead.
func (e *RFC6749Error) Sanitize() *RFC6749Error {
	err := *e
	err.DebugField = ""

	return &err
}

// WithExposeDebug if set to true exposes debug messages.
func (e *RFC6749Error) WithExposeDebug(exposeDebug bool) *RFC6749Error {
	err := *e
	err.exposeDebug = exposeDebug

	return &err
}

// GetDescription returns a more descriptive description, combined with hint and debug (when available).
func (e *RFC6749Error) GetDescription() string {
	description := i18n.GetMessageOrDefault(e.catalog, e.ErrorField, e.lang, e.DescriptionField)
	if hint := e.getLocalizedHint(); hint != "" {
		description += " " + hint
	}

	if e.exposeDebug && e.DebugField != "" {
		description += " " + e.DebugField
	}

	return strings.ReplaceAll(description, "\"", "'")
}

// RFC6749ErrorJSON is a helper struct for JSON encoding/decoding of RFC6749Error.
type RFC6749ErrorJSON struct {
	Name        string `json:"error"`
	Description string `json:"error_description"`
	Hint        string `json:"error_hint,omitempty"`
	Code        int    `json:"status_code,omitempty"`
	Debug       string `json:"error_debug,omitempty"`
}

// UnmarshalJSON decodes a JSON-encoded error response into the receiver, automatically enabling legacy formatting when
// the payload contains the legacy 'error_hint' or 'error_debug' fields.
func (e *RFC6749Error) UnmarshalJSON(b []byte) error {
	var data RFC6749ErrorJSON

	if err := json.Unmarshal(b, &data); err != nil {
		return err
	}

	e.ErrorField = data.Name
	e.CodeField = data.Code
	e.DescriptionField = data.Description

	if len(data.Hint+data.Debug) > 0 {
		e.HintField = data.Hint
		e.DebugField = data.Debug
		e.useLegacyFormat = true
	}

	return nil
}

// MarshalJSON encodes the error using either the RFC 6749 short form ('error' and 'error_description') or the legacy
// long form depending on the receiver's configured format. Debug information is only included when WithExposeDebug has
// been set.
func (e RFC6749Error) MarshalJSON() ([]byte, error) {
	if !e.useLegacyFormat {
		return e.marshalWithExtra(&RFC6749ErrorJSON{
			Name:        e.ErrorField,
			Description: e.GetDescription(),
		})
	}

	var debug string
	if e.exposeDebug {
		debug = e.DebugField
	}

	return e.marshalWithExtra(&RFC6749ErrorJSON{
		Name:        e.ErrorField,
		Description: e.DescriptionField,
		Hint:        e.HintField,
		Code:        e.CodeField,
		Debug:       debug,
	})
}

func (e RFC6749Error) marshalWithExtra(data *RFC6749ErrorJSON) ([]byte, error) {
	encoded, err := json.Marshal(data)
	if err != nil || len(e.extra) == 0 {
		return encoded, err
	}

	members := map[string]any{}

	if err = json.Unmarshal(encoded, &members); err != nil {
		return nil, err
	}

	for key, value := range e.extra {
		if _, ok := members[key]; !ok {
			members[key] = value
		}
	}

	return json.Marshal(members)
}

// ToValues serializes the error into [url.Values] suitable for use as an authorize endpoint error response in any
// response mode. Legacy-format errors produce additional 'error_hint' and 'error_debug' fields. Characters outside the
// set permitted for the 'error_description' parameter are replaced in every descriptive field, except that a localized
// description or hint containing such characters is replaced by the default message.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1
func (e *RFC6749Error) ToValues() url.Values {
	values := url.Values{}
	values.Set("error", e.ErrorField)
	values.Set("error_description", e.getRepresentableDescription())

	if e.useLegacyFormat {
		values.Set("error_description", sanitizeErrorDescription(e.DescriptionField))

		if e.HintField != "" {
			values.Set("error_hint", sanitizeErrorDescription(e.HintField))
		}

		if e.DebugField != "" && e.exposeDebug {
			values.Set("error_debug", sanitizeErrorDescription(e.DebugField))
		}
	}

	return values
}

func (e *RFC6749Error) getRepresentableDescription() string {
	if description := e.GetDescription(); isErrorDescriptionRepresentable(description) {
		return sanitizeErrorDescription(description)
	}

	return sanitizeErrorDescription(e.WithLocalizer(nil, e.lang).GetDescription())
}

func isErrorDescriptionRepresentable(description string) bool {
	for _, r := range description {
		if r < 0x20 || r > 0x7E {
			return false
		}
	}

	return true
}

func sanitizeErrorDescription(description string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '"':
			return '\''
		case r == '\\', r < 0x20, r > 0x7E:
			return ' '
		default:
			return r
		}
	}, description)
}

func (e *RFC6749Error) getLocalizedHint() string {
	if e.hintIDField == "" {
		return e.HintField
	}

	return i18n.GetMessageOrDefault(e.catalog, e.hintIDField, e.lang, e.HintField, e.hintArgs...)
}

// ErrorToRFC6749ErrorFallback behaves like ErrorToRFC6749Error but returns a copy of fallback (wrapping err) instead of
// the generic 'unknown_error' when err is not already a known RFC6749Error.
func ErrorToRFC6749ErrorFallback(err error, fallback *RFC6749Error) *RFC6749Error {
	if e, ok := stderr.AsType[*RFC6749Error](err); ok {
		return e
	}

	return fallback.WithWrap(err).WithDebugError(err)
}

// ErrorToDebugRFC6749Error converts the provided error to a *DebugRFC6749Error provided it is not nil and can be
// cast as a *RFC6749Error.
func ErrorToDebugRFC6749Error(err error) (rfc error) {
	if err == nil {
		return nil
	}

	if e, ok := stderr.AsType[*RFC6749Error](err); ok {
		return &DebugRFC6749Error{e}
	}

	return err
}

// DebugRFC6749Error is a decorator type which makes the underlying *RFC6749Error expose debug information and
// show the full error description.
type DebugRFC6749Error struct {
	*RFC6749Error
}

// Error implements the builtin error interface and shows the error with its debug info and description.
func (err *DebugRFC6749Error) Error() string {
	return err.WithExposeDebug(true).GetDescription()
}

func (f *Fosite) writeFallbackJSONError(ctx context.Context, rw http.ResponseWriter, err error) {
	writeFallbackJSONError(ctx, f.Config, rw, err)
}

func (f *Fosite) writeJSON(ctx context.Context, rw http.ResponseWriter, code int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		f.writeFallbackJSONError(ctx, rw, err)

		return
	}

	rw.WriteHeader(code)
	_, _ = rw.Write(data)
}

func writeFallbackJSONError(ctx context.Context, config SendDebugMessagesToClientsProvider, rw http.ResponseWriter, err error) {
	if config.GetSendDebugMessagesToClients(ctx) {
		http.Error(rw, fmt.Sprintf(errJSONFormatDebug, errServerErrorName, errServerErrorDescription, EscapeJSONString(err.Error())), http.StatusInternalServerError)
	} else {
		http.Error(rw, fmt.Sprintf(errJSONFormat, errServerErrorName, errServerErrorDescription), http.StatusInternalServerError)
	}
}

var (
	_ errorsx.DebugCarrier      = new(RFC6749Error)
	_ errorsx.ReasonCarrier     = new(RFC6749Error)
	_ errorsx.RequestIDCarrier  = new(RFC6749Error)
	_ errorsx.StatusCarrier     = new(RFC6749Error)
	_ errorsx.StatusCodeCarrier = new(RFC6749Error)
	_ errorsx.DetailsCarrier    = new(RFC6749Error)
)
