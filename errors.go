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
	"authelia.com/provider/oauth2/internal/httpguard"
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

	// ASVS v5.0.0-16.5.1: a generic message must be returned for an unexpected error; the cause is only kept in the
	// debug field.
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

	// ASVS v5.0.0-16.5.1: internal error detail must not reach the consumer; the debug field is only described when it
	// is exposed, which is not the default.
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
	// ASVS v5.0.0-16.5.1: internal error detail must not reach the consumer; the debug field is only serialized when it
	// is exposed, which is not the default.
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

		// ASVS v5.0.0-16.5.1: internal error detail must not reach the consumer; the debug parameter is only added when
		// it is exposed, which is not the default.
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
	// ASVS v5.0.0-1.2.1: output must be encoded for its context; characters outside those RFC 6749 permits in an error
	// description are replaced.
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
	// ASVS v5.0.0-1.2.3: output must be escaped when building JSON; the body is produced by the JSON encoder.
	data, err := json.Marshal(value)
	if err != nil {
		f.writeFallbackJSONError(ctx, rw, err)

		return
	}

	rw.WriteHeader(code)
	_, _ = rw.Write(data)
}

func writeFallbackJSONError(ctx context.Context, config SendDebugMessagesToClientsProvider, rw http.ResponseWriter, err error) {
	// ASVS v5.0.0-16.5.1: internal error detail must not reach the consumer; the debug field is withheld unless
	// SendDebugMessagesToClients is set, which is not the default.
	if config.GetSendDebugMessagesToClients(ctx) {
		// ASVS v5.0.0-1.2.3: output must be escaped when building JSON; the error is escaped before it is placed in the
		// template.
		// MISS ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; http.Error sets text/plain
		// although the body is JSON.
		http.Error(rw, fmt.Sprintf(errJSONFormatDebug, errServerErrorName, errServerErrorDescription, EscapeJSONString(err.Error())), http.StatusInternalServerError)
	} else {
		// MISS ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; http.Error sets text/plain
		// although the body is JSON.
		http.Error(rw, fmt.Sprintf(errJSONFormat, errServerErrorName, errServerErrorDescription), http.StatusInternalServerError)
	}
}

var errBackChannelAuthenticationDecided = ErrInvalidRequest.WithHint("The backchannel authentication request is already decided.")

var (
	// ErrClientSecretNotRegistered is returned when the client has no secret registered to check against.
	ErrClientSecretNotRegistered = errors.New("error occurred checking the client secret: the client is not registered with a secret")

	// ErrClientSecretExpired is returned when the client's secret has passed the expiry recorded at registration.
	ErrClientSecretExpired = errors.New("error occurred checking the client secret: the client secret has expired")
)

// ErrClientRegistrationLimitReached is returned by ClientRegistrationCounterStorage.ReserveClientRegistration when the
// count for the key already equals the maximum.
var ErrClientRegistrationLimitReached = errors.New("client registration limit reached")

// ErrDiscoveryOpenIDConnectNotRegistered is returned when the OpenID Provider Metadata is requested but no OpenID
// Connect handler is registered.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
var ErrDiscoveryOpenIDConnectNotRegistered = errors.New("the openid provider metadata requires an OpenID Connect handler to be registered")

var (
	// ErrInvalidatedAuthorizeCode is an error indicating that an authorization code has been
	// used previously.
	ErrInvalidatedAuthorizeCode = errors.New("Authorization code has ben invalidated")

	// ErrInvalidatedDeviceCode is an error indicating that a device code has been used previously.
	ErrInvalidatedDeviceCode = errors.New("Device code has been invalidated")

	// ErrCredentialOfferConsumed is an error indicating that the issuer_state or the pre-authorized code of a Credential
	// Offer has been used previously.
	ErrCredentialOfferConsumed = errors.New("credential offer handle has been consumed")

	// ErrCredentialOfferTxCodeExhausted is an error indicating that the 'tx_code' attempts of a Credential Offer have
	// all been used.
	ErrCredentialOfferTxCodeExhausted = errors.New("credential offer tx_code attempts have been exhausted")

	// ErrCredentialIssuancePending is returned by a CredentialDatasetProvider or a DeferredCredentialDatasetProvider to
	// defer the issuance of a credential. Return a CredentialIssuancePending to also set the polling interval.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
	ErrCredentialIssuancePending = errors.New("credential issuance is pending")

	// ErrCredentialStatusListConflict is returned by CredentialStatusStorage when a Status List identifier is already
	// stored.
	ErrCredentialStatusListConflict = errors.New("credential status list already exists")

	// ErrCredentialStatusIndexTaken is returned by CredentialStatusStorage when a Status List index is already
	// reserved.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.3
	ErrCredentialStatusIndexTaken = errors.New("credential status index is already allocated")

	// ErrCredentialStatusListClosed is returned by CredentialStatusStorage when a Status List takes no more entries.
	ErrCredentialStatusListClosed = errors.New("credential status list is closed")

	// ErrCredentialStatusValue is returned when a status value does not fit the bits of a Status List.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-4.1
	ErrCredentialStatusValue = errors.New("credential status value does not fit the status list bits")

	// errCredentialStatusDrawsExhausted is returned when credentialStatusMaxDraws draws on one list found no free index.
	errCredentialStatusDrawsExhausted = errors.New("no free status list index was drawn")

	// ErrInvalidatedUserCode is an error indicating that a user code has been used previously.
	ErrInvalidatedUserCode = errors.New("user code has been invalidated")

	// ErrDeviceAuthorizeDecided is an error indicating that the user already approved or denied a device authorization
	// request.
	ErrDeviceAuthorizeDecided = errors.New("device authorization has already been decided")

	// ErrInvalidatedCIBASession is an error indicating that a CIBA authentication request has been used previously.
	ErrInvalidatedCIBASession = errors.New("CIBA authentication request has been invalidated")

	// ErrCIBADecided is an error indicating that the user already approved or denied a CIBA authentication request.
	ErrCIBADecided = errors.New("CIBA authentication request has already been decided")

	// ErrDuplicateUserCode is an error indicating that a user code signature is already held by another device code
	// session.
	ErrDuplicateUserCode = errors.New("user code is already in use")

	// ErrUserCodeUnknown is an error indicating that no device authorization request holds the presented user code.
	ErrUserCodeUnknown = errors.New("user code is unknown")

	// ErrUserCodeExpired is an error indicating that the presented user code has expired.
	ErrUserCodeExpired = errors.New("user code has expired")

	// ErrUserCodeDecided is an error indicating that the device authorization request of the presented user code was
	// already approved, denied or redeemed.
	ErrUserCodeDecided = errors.New("user code has already been decided")

	// ErrUserCodeClaimed is an error indicating that the presented user code is bound to another subject, the one who
	// first presented it.
	ErrUserCodeClaimed = errors.New("user code has been claimed by another subject")

	// ErrPKCEChallengeReused is an error indicating that the client already used the PKCE code challenge in an
	// authorization request whose record has not yet expired.
	ErrPKCEChallengeReused = errors.New("PKCE code challenge has already been used by the client")

	// ErrOpenIDConnectNonceReused is an error indicating that the client already used the OpenID Connect nonce in an
	// authorization request whose record has not yet expired.
	ErrOpenIDConnectNonceReused = errors.New("OpenID Connect nonce has already been used by the client")

	// ErrSerializationFailure is an error indicating that the transactional capable storage could not guarantee
	// consistency of Update & Delete operations on the same rows between multiple sessions. It does not by itself mean a
	// token was replayed. The token endpoint handlers read the code or refresh token again after rolling the transaction
	// back, and treat the request as a replay only if another request has invalidated it.
	ErrSerializationFailure = errors.New("The request could not be completed due to concurrent access")

	// ErrSSFStreamUpdatePending is returned by an SSFStreamPolicy that is unable to decide whether a Shared Signals
	// Framework stream status update may complete. The update is answered with 202 and the stored status, which is not
	// changed.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.2
	ErrSSFStreamUpdatePending = errors.New("the stream status update is pending")

	// ErrSSFStreamPaused is matched by the error of a delivery that was not attempted because the Shared Signals
	// Framework stream is paused. The Security Event Token should be held and sent once the stream is enabled.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
	ErrSSFStreamPaused = errors.New("the stream is paused")

	// ErrSSFStreamDisabled is matched by the error of a delivery that was not attempted because the Shared Signals
	// Framework stream is disabled. The Security Event Token is not held for later.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
	ErrSSFStreamDisabled = errors.New("the stream is disabled")

	// ErrUnknownRequest is returned when the handler is not responsible for the request.
	ErrUnknownRequest = &RFC6749Error{
		ErrorField:       errUnknownErrorName,
		DescriptionField: "The handler is not responsible for this request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRequest is returned when the request is missing a required parameter, includes an invalid parameter value or a repeated parameter, or is otherwise malformed (the 'invalid_request' error).
	ErrInvalidRequest = &RFC6749Error{
		ErrorField:       errInvalidRequestName,
		DescriptionField: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed.",
		HintField:        "Make sure that the various parameters are correct, be aware of case sensitivity and trim your parameters. Make sure that the client you are using has exactly whitelisted the redirect_uri you specified.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnauthorizedClient is returned when the client is not authorized to request a token using the method used (the 'unauthorized_client' error).
	ErrUnauthorizedClient = &RFC6749Error{
		ErrorField:       errUnauthorizedClientName,
		DescriptionField: "The client is not authorized to request a token using this method.",
		HintField:        "Make sure that client id and secret are correctly specified and that the client exists.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrAccessDenied is returned when the resource owner or authorization server denied the request (the 'access_denied' error).
	ErrAccessDenied = &RFC6749Error{
		ErrorField:       errAccessDeniedName,
		DescriptionField: "The resource owner or authorization server denied the request.",
		HintField:        "Make sure that the request you are making is valid. Maybe the credential or request parameters you are using are limited in scope or otherwise restricted.",
		CodeField:        http.StatusForbidden,
	}
	// ErrUnsupportedResponseType is returned when the authorization server does not support obtaining a token using the response type (the 'unsupported_response_type' error).
	ErrUnsupportedResponseType = &RFC6749Error{
		ErrorField:       errUnsupportedResponseTypeName,
		DescriptionField: "The authorization server does not support obtaining a token using this method.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidScope is returned when the requested scope is invalid, unknown, or malformed (the 'invalid_scope' error).
	ErrInvalidScope = &RFC6749Error{
		ErrorField:       errInvalidScopeName,
		DescriptionField: "The requested scope is invalid, unknown, or malformed.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInsufficientScope is returned when the request requires higher privileges than the access token provides (the 'insufficient_scope' error).
	ErrInsufficientScope = &RFC6749Error{
		ErrorField:       errInsufficientScopeName,
		DescriptionField: "The request requires higher privileges than provided by the Access Token.",
		CodeField:        http.StatusForbidden,
	}
	// ErrServerError is returned when the authorization server encountered an unexpected condition (the 'server_error' error).
	ErrServerError = &RFC6749Error{
		ErrorField:       errServerErrorName,
		DescriptionField: errServerErrorDescription,
		CodeField:        http.StatusInternalServerError,
	}
	// ErrTemporarilyUnavailable is returned when the authorization server is temporarily unable to handle the request (the 'temporarily_unavailable' error).
	ErrTemporarilyUnavailable = &RFC6749Error{
		ErrorField:       errTemporarilyUnavailableName,
		DescriptionField: "The authorization server is currently unable to handle the request due to a temporary overloading or maintenance of the server.",
		CodeField:        http.StatusServiceUnavailable,
	}
	// ErrUnsupportedTokenType is returned when the authorization server does not support the revocation of the presented
	// token type (the 'unsupported_token_type' error).
	//
	// See: https://www.rfc-editor.org/rfc/rfc7009#section-2.2.1
	ErrUnsupportedTokenType = &RFC6749Error{
		ErrorField:       errUnsupportedTokenTypeName,
		DescriptionField: "The authorization server does not support the revocation of the presented token type.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnsupportedGrantType is returned when the authorization grant type is not supported by the authorization server (the 'unsupported_grant_type' error).
	ErrUnsupportedGrantType = &RFC6749Error{
		ErrorField:       errUnsupportedGrantTypeName,
		DescriptionField: "The authorization grant type is not supported by the authorization server.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidGrant is returned when the authorization grant or refresh token is invalid, expired, revoked, mismatched, or was issued to another client (the 'invalid_grant' error).
	ErrInvalidGrant = &RFC6749Error{
		ErrorField:       errInvalidGrantName,
		DescriptionField: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidClient is returned when client authentication failed (the 'invalid_client' error).
	ErrInvalidClient = &RFC6749Error{
		ErrorField:       errInvalidClientName,
		DescriptionField: "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method).",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrInvalidState is returned when the state parameter is missing or too short to be considered secure.
	ErrInvalidState = &RFC6749Error{
		ErrorField:       errInvalidStateName,
		DescriptionField: "The state is missing or does not have enough characters and is therefore considered too weak.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrMisconfiguration is returned when the request failed because of an internal error that is probably caused by misconfiguration.
	ErrMisconfiguration = &RFC6749Error{
		ErrorField:       errMisconfigurationName,
		DescriptionField: "The request failed because of an internal error that is probably caused by misconfiguration.",
		CodeField:        http.StatusInternalServerError,
	}
	// ErrInsufficientEntropy is returned when a security parameter such as state or nonce has insufficient entropy.
	ErrInsufficientEntropy = &RFC6749Error{
		ErrorField:       errInsufficientEntropyName,
		DescriptionField: "The request used a security parameter (e.g., anti-replay, anti-csrf) with insufficient entropy.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrNotFound is returned when a requested resource could not be found.
	ErrNotFound = &RFC6749Error{
		ErrorField:       errNotFoundName,
		DescriptionField: "Could not find the requested resource(s).",
		CodeField:        http.StatusNotFound,
	}
	// ErrSSFStreamConflict is returned when the client already has a Shared Signals Framework stream.
	ErrSSFStreamConflict = &RFC6749Error{
		ErrorField:       errConflictName,
		DescriptionField: "The client already has a stream.",
		CodeField:        http.StatusConflict,
	}
	// ErrSSFVerificationThrottled is returned when a Shared Signals Framework stream was verified too recently.
	ErrSSFVerificationThrottled = &RFC6749Error{
		ErrorField:       errTooManyRequestsName,
		DescriptionField: "The stream was verified too recently.",
		CodeField:        http.StatusTooManyRequests,
	}
	// ErrTooManyRequests is returned when a rate limit refuses the request.
	ErrTooManyRequests = &RFC6749Error{
		ErrorField:       errTooManyRequestsName,
		DescriptionField: "The request was refused because too many requests have been made.",
		CodeField:        http.StatusTooManyRequests,
	}
	// ErrRequestUnauthorized is returned when the request could not be authorized.
	ErrRequestUnauthorized = &RFC6749Error{
		ErrorField:       errRequestUnauthorizedName,
		DescriptionField: "The request could not be authorized.",
		HintField:        "Check that you provided valid credentials in the right format.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrTokenSignatureMismatch is returned when the token signature does not match.
	ErrTokenSignatureMismatch = &RFC6749Error{
		ErrorField:       errTokenSignatureMismatchName,
		DescriptionField: "Token signature mismatch.",
		HintField:        hintValidTokenFormat,
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTokenFormat is returned when the token is expired, revoked, malformed, or otherwise invalid.
	ErrInvalidTokenFormat = &RFC6749Error{
		ErrorField:       errInvalidTokenFormatName,
		DescriptionField: "The token provided is expired, revoked, malformed, or invalid for other reasons.",
		HintField:        hintValidTokenFormat,
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidToken is a resource-server rejection per RFC 8705 Section 3: a protected-resource request bearing a
	// certificate-bound access token whose certificate does not match the binding must be rejected with HTTP 401 and
	// the 'invalid_token' error code. It deliberately reuses errInvalidTokenFormatName, the same error code as
	// ErrInvalidTokenFormat, but with HTTP 401 instead of 400; RFC6749Error.Is compares both ErrorField and CodeField,
	// so the two remain distinguishable by [errors.Is].
	ErrInvalidToken = &RFC6749Error{
		ErrorField:       errInvalidTokenFormatName,
		DescriptionField: "The access token provided is expired, revoked, malformed, or invalid for other reasons.",
		HintField:        "The access token is invalid or was not presented in the manner it is bound to.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrInvalidDPoPProof is returned when the DPoP proof is missing or invalid (the 'invalid_dpop_proof' error).
	ErrInvalidDPoPProof = &RFC6749Error{
		ErrorField:       errInvalidDPoPProofName,
		DescriptionField: "The DPoP proof is missing or invalid.",
		HintField:        "The request was made with an invalid, malformed, expired, or missing DPoP proof JWT.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUseDPoPNonce is returned when the authorization server requires a nonce in the DPoP proof (the 'use_dpop_nonce' error).
	ErrUseDPoPNonce = &RFC6749Error{
		ErrorField:       errUseDPoPNonceName,
		DescriptionField: "Authorization server requires nonce in DPoP proof.",
		HintField:        "Retry the request including a 'nonce' claim in the DPoP proof using the value from the most recent 'DPoP-Nonce' response header.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUseAttestationChallenge is returned when the Client Attestation PoP JWT does not carry an expected
	// server-provided challenge (the 'use_attestation_challenge' error). The written response carries a fresh
	// challenge in the OAuth-Client-Attestation-Challenge header.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-7.4
	ErrUseAttestationChallenge = &RFC6749Error{
		ErrorField:       errUseAttestationChallengeName,
		DescriptionField: "Authorization server requires a fresh challenge in the client attestation proof of possession.",
		HintField:        "Retry the request including a 'challenge' claim in the client attestation proof of possession using the value from the 'OAuth-Client-Attestation-Challenge' response header.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUseFreshAttestation is returned when the Client Attestation JWT is not fresh enough (the
	// 'use_fresh_attestation' error).
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-7.4
	ErrUseFreshAttestation = &RFC6749Error{
		ErrorField:       errUseFreshAttestationName,
		DescriptionField: "The client attestation is not fresh enough.",
		HintField:        "Retry the request with a newly issued client attestation.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidNonce is returned when a key proof in a Credential Request has an invalid 'c_nonce' (the
	// 'invalid_nonce' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidNonce = &RFC6749Error{
		ErrorField:       errInvalidNonceName,
		DescriptionField: "At least one of the key proofs contains an invalid 'c_nonce' value.",
		HintField:        "Retrieve a new 'c_nonce' value from the Nonce Endpoint.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidProof is returned when a key proof in a Credential Request is invalid (the 'invalid_proof' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidProof = &RFC6749Error{
		ErrorField:       errInvalidProofName,
		DescriptionField: "At least one of the key proofs is invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidCredentialRequest is returned when a Credential Request is missing a required parameter, includes an
	// unsupported parameter or parameter value, repeats a parameter, or is otherwise malformed (the
	// 'invalid_credential_request' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidCredentialRequest = &RFC6749Error{
		ErrorField:       errInvalidCredentialRequestName,
		DescriptionField: "The Credential Request is missing a required parameter, includes an unsupported parameter or parameter value, repeats the same parameter, or is otherwise malformed.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnknownCredentialConfiguration is returned when the requested credential configuration is unknown (the
	// 'unknown_credential_configuration' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrUnknownCredentialConfiguration = &RFC6749Error{
		ErrorField:       errUnknownCredentialConfigName,
		DescriptionField: "The requested Credential Configuration is unknown.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnknownCredentialIdentifier is returned when the requested credential identifier is unknown (the
	// 'unknown_credential_identifier' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrUnknownCredentialIdentifier = &RFC6749Error{
		ErrorField:       errUnknownCredentialIdentifierName,
		DescriptionField: "The requested Credential identifier is unknown.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidEncryptionParameters is returned when the encryption parameters of a Credential Request are invalid
	// or missing (the 'invalid_encryption_parameters' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidEncryptionParameters = &RFC6749Error{
		ErrorField:       errInvalidEncryptionParametersName,
		DescriptionField: "The encryption parameters in the Credential Request are either invalid or missing.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrCredentialRequestDenied is returned when the Credential Issuer does not accept the Credential Request (the
	// 'credential_request_denied' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrCredentialRequestDenied = &RFC6749Error{
		ErrorField:       errCredentialRequestDeniedName,
		DescriptionField: "The Credential Request has not been accepted by the Credential Issuer.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTransactionID is returned when a Deferred Credential Request carries a 'transaction_id' which was not
	// issued by the Credential Issuer, has expired, belongs to another grant, or was already used to obtain a Credential
	// (the 'invalid_transaction_id' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
	ErrInvalidTransactionID = &RFC6749Error{
		ErrorField:       errInvalidTransactionIDName,
		DescriptionField: "The Deferred Credential Request contains an invalid 'transaction_id'.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidNotificationID is returned when a Notification Request carries a 'notification_id' which was not
	// issued by the Credential Issuer, has expired, or belongs to another grant (the 'invalid_notification_id' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
	ErrInvalidNotificationID = &RFC6749Error{
		ErrorField:       errInvalidNotificationIDName,
		DescriptionField: "The Notification Request contains an invalid 'notification_id'.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidNotificationRequest is returned when a Notification Request is missing a required parameter, includes
	// an unsupported parameter value, repeats a parameter, or is otherwise malformed (the 'invalid_notification_request'
	// error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
	ErrInvalidNotificationRequest = &RFC6749Error{
		ErrorField:       errInvalidNotificationRequestName,
		DescriptionField: "The Notification Request is missing a required parameter, includes an unsupported parameter value, repeats a parameter, or is otherwise malformed.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrTokenExpired is returned when the token has expired.
	ErrTokenExpired = &RFC6749Error{
		ErrorField:       errTokenExpiredName,
		DescriptionField: "Token expired.",
		HintField:        "The token expired.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrScopeNotGranted is returned when the token was not granted the requested scope.
	ErrScopeNotGranted = &RFC6749Error{
		ErrorField:       errScopeNotGrantedName,
		DescriptionField: "The token was not granted the requested scope.",
		HintField:        "The resource owner did not grant the requested scope.",
		CodeField:        http.StatusForbidden,
	}
	// ErrTokenClaim is returned when the token failed validation due to a claim mismatch.
	ErrTokenClaim = &RFC6749Error{
		ErrorField:       errTokenClaimName,
		DescriptionField: "The token failed validation due to a claim mismatch.",
		HintField:        "One or more token claims failed validation.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrInactiveToken is returned when the token is inactive because it is malformed, expired, or otherwise invalid.
	ErrInactiveToken = &RFC6749Error{
		ErrorField:       errTokenInactiveName,
		DescriptionField: "Token is inactive because it is malformed, expired or otherwise invalid.",
		HintField:        "Token validation failed.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrLoginRequired is returned when the authorization server requires end-user authentication (the 'login_required' error).
	ErrLoginRequired = &RFC6749Error{
		ErrorField:       errLoginRequiredName,
		DescriptionField: "The Authorization Server requires End-User authentication.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInteractionRequired is returned when the authorization server requires end-user interaction to proceed (the 'interaction_required' error).
	ErrInteractionRequired = &RFC6749Error{
		DescriptionField: "The Authorization Server requires End-User interaction of some form to proceed.",
		ErrorField:       errInteractionRequiredName,
		CodeField:        http.StatusBadRequest,
	}
	// ErrConsentRequired is returned when the authorization server requires end-user consent (the 'consent_required' error).
	ErrConsentRequired = &RFC6749Error{
		ErrorField:       errConsentRequiredName,
		DescriptionField: "The Authorization Server requires End-User consent.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrRequestNotSupported is returned when the authorization server does not support the request parameter (the 'request_not_supported' error).
	ErrRequestNotSupported = &RFC6749Error{
		ErrorField:       errRequestNotSupportedName,
		DescriptionField: "The authorization server does not support the use of the request parameter.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrRequestURINotSupported is returned when the authorization server does not support the request_uri parameter (the 'request_uri_not_supported' error).
	ErrRequestURINotSupported = &RFC6749Error{
		ErrorField:       errRequestURINotSupportedName,
		DescriptionField: "The authorization server does not support the use of the request_uri parameter.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrRegistrationNotSupported is returned when the OpenID Provider does not support the registration parameter (the 'registration_not_supported' error).
	ErrRegistrationNotSupported = &RFC6749Error{
		ErrorField:       errRegistrationNotSupportedName,
		DescriptionField: "The OP does not support use of the registration parameter.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRequestURI is returned when the request_uri returns an error or contains invalid data (the 'invalid_request_uri' error).
	ErrInvalidRequestURI = &RFC6749Error{
		ErrorField:       errInvalidRequestURIName,
		DescriptionField: "The request_uri in the authorization request returns an error or contains invalid data.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRequestObject is returned when the request parameter contains an invalid Request Object (the 'invalid_request_object' error).
	ErrInvalidRequestObject = &RFC6749Error{
		ErrorField:       errInvalidRequestObjectName,
		DescriptionField: "The request parameter contains an invalid Request Object.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrJTIKnown is returned when the jti was already used.
	ErrJTIKnown = &RFC6749Error{
		ErrorField:       errJTIKnownName,
		DescriptionField: "The jti was already used.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrAuthorizationPending is returned when the device authorization request is still pending (the 'authorization_pending' error per RFC 8628 Section 3.5).
	ErrAuthorizationPending = &RFC6749Error{
		ErrorField:       errAuthorizationPendingName,
		DescriptionField: "The authorization request is still pending as the end user hasn't yet completed the user-interaction steps.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrDeviceExpiredToken is returned when the device_code has expired (the 'expired_token' error per RFC 8628 Section 3.5).
	ErrDeviceExpiredToken = &RFC6749Error{
		ErrorField:       errDeviceExpiredTokenName,
		DescriptionField: "The device_code has expired, and the device authorization session has concluded.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrSlowDown is returned when the client polled too frequently (the 'slow_down' error per RFC 8628 Section 3.5).
	ErrSlowDown = &RFC6749Error{
		ErrorField:       errSlowDownName,
		DescriptionField: "Too many requests within a short time period.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnknownUserID is the 'unknown_user_id' error. It tells a client whether a hint identifies an end user, so
	// requests should be rate limited per end user and client to limit enumeration.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.13
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.14
	ErrUnknownUserID = &RFC6749Error{
		ErrorField:       errUnknownUserIDName,
		DescriptionField: "The OpenID Provider is not able to identify which end-user the Client wishes to be authenticated.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrExpiredLoginHintToken is returned when the login_hint_token has expired (the 'expired_login_hint_token' error).
	ErrExpiredLoginHintToken = &RFC6749Error{
		ErrorField:       errExpiredLoginHintTokenName,
		DescriptionField: "The login_hint_token provided in the authentication request is not valid because it has expired.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrMissingUserCode is returned when a required user code is missing from the authentication request (the 'missing_user_code' error).
	ErrMissingUserCode = &RFC6749Error{
		ErrorField:       errMissingUserCodeName,
		DescriptionField: "The user code was required but missing from the authentication request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidUserCode is returned when the user code is invalid (the 'invalid_user_code' error).
	ErrInvalidUserCode = &RFC6749Error{
		ErrorField:       errInvalidUserCodeName,
		DescriptionField: "The user code was invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidBindingMessage is returned when the binding message is invalid or unacceptable (the 'invalid_binding_message' error).
	ErrInvalidBindingMessage = &RFC6749Error{
		ErrorField:       errInvalidBindingMessageName,
		DescriptionField: "The binding message is invalid or unacceptable for use in the context of the given request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrTransactionFailed is returned when the OpenID Provider could not complete the transaction (the 'transaction_failed' error).
	ErrTransactionFailed = &RFC6749Error{
		ErrorField:       errTransactionFailedName,
		DescriptionField: "The OpenID Provider encountered an unexpected condition that prevented it from successfully completing the transaction.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTarget is returned when the requested resource is invalid, missing, unknown, or malformed (the 'invalid_target' error per RFC 8707 Section 2).
	ErrInvalidTarget = &RFC6749Error{
		ErrorField:       errInvalidTargetName,
		DescriptionField: "The requested resource is invalid, missing, unknown, or malformed.",
		HintField:        "Ensure the requested resource is an absolute URI without a fragment component that identifies a resource server known to the authorization server and that it is permitted for this client.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInsufficientUserAuthentication is returned when the end-user authentication does not meet the requirements of the request (the 'insufficient_user_authentication' error).
	ErrInsufficientUserAuthentication = &RFC6749Error{
		ErrorField:       errInsufficientUserAuthenticationName,
		DescriptionField: "The authentication of the End-User does not meet the requirements of the request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnmetAuthenticationRequirements is returned when the authorization server cannot meet the authentication requirements of the relying party (the 'unmet_authentication_requirements' error).
	ErrUnmetAuthenticationRequirements = &RFC6749Error{
		ErrorField:       errUnmetAuthenticationRequirementsName,
		DescriptionField: "The Authorization Server is unable to meet the requirements of the Relying Party for the authentication of the End-User.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidAuthorizationDetails is returned when the requested authorization details are invalid, unknown, or malformed (the 'invalid_authorization_details' error per RFC 9396).
	ErrInvalidAuthorizationDetails = &RFC6749Error{
		ErrorField:       errInvalidAuthorizationDetailsName,
		DescriptionField: "The requested authorization details are invalid, unknown, or malformed.",
		HintField:        "Ensure every authorization details object has a type supported by the authorization server, conforms to that type's definition, and is permitted for this client.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidGrantID is returned when the requested grant is unknown or invalid (the 'invalid_grant_id' error).
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.4
	ErrInvalidGrantID = &RFC6749Error{
		ErrorField:       errInvalidGrantIDName,
		DescriptionField: "The requested grant is unknown or invalid.",
		HintField:        "Ensure the 'grant_id' parameter identifies a grant which was issued to this client and has not been revoked.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidClientMetadata is returned when a client metadata field value is invalid (the 'invalid_client_metadata' error per RFC 7591 Section 3.2.2).
	ErrInvalidClientMetadata = &RFC6749Error{
		ErrorField:       errInvalidClientMetadataName,
		DescriptionField: "The value of one of the client metadata fields is invalid and the server has rejected this request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRedirectURI is returned when a redirection URI is invalid (the 'invalid_redirect_uri' error per RFC 7591 Section 3.2.2).
	ErrInvalidRedirectURI = &RFC6749Error{
		ErrorField:       errInvalidRedirectURIName,
		DescriptionField: "The value of one or more redirection URIs is invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidSoftwareStatement is returned when the software statement is invalid (the 'invalid_software_statement' error per RFC 7591 Section 3.2.2).
	ErrInvalidSoftwareStatement = &RFC6749Error{
		ErrorField:       errInvalidSoftwareStatementName,
		DescriptionField: "The software statement presented is invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnapprovedSoftwareStatement is returned when the software statement is not approved for use by the authorization server (the 'unapproved_software_statement' error per RFC 7591 Section 3.2.2).
	ErrUnapprovedSoftwareStatement = &RFC6749Error{
		ErrorField:       errUnapprovedSoftwareStatementName,
		DescriptionField: "The software statement presented is not approved for use by this authorization server.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTrustChain is returned when the Trust Chain of an entity cannot be validated (the 'invalid_trust_chain'
	// error).
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	ErrInvalidTrustChain = &RFC6749Error{
		ErrorField:       errInvalidTrustChainName,
		DescriptionField: "The Trust Chain cannot be validated.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTrustAnchor is returned when the Trust Anchor cannot be found or used (the 'invalid_trust_anchor'
	// error).
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	ErrInvalidTrustAnchor = &RFC6749Error{
		ErrorField:       errInvalidTrustAnchorName,
		DescriptionField: "The Trust Anchor cannot be found or used.",
		CodeField:        http.StatusNotFound,
	}
	// ErrInvalidMetadata is returned when metadata or metadata policy values are invalid or conflict (the
	// 'invalid_metadata' error).
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	ErrInvalidMetadata = &RFC6749Error{
		ErrorField:       errInvalidMetadataName,
		DescriptionField: "Metadata or Metadata Policy values are invalid or conflict.",
		CodeField:        http.StatusBadRequest,
	}
)

// ErrSpecialUseAddress is returned, wrapped, when a guarded HTTP client refuses to connect to a special-use address.
var ErrSpecialUseAddress = httpguard.ErrSpecialUseAddress

var (
	_ errorsx.DebugCarrier      = new(RFC6749Error)
	_ errorsx.ReasonCarrier     = new(RFC6749Error)
	_ errorsx.RequestIDCarrier  = new(RFC6749Error)
	_ errorsx.StatusCarrier     = new(RFC6749Error)
	_ errorsx.StatusCodeCarrier = new(RFC6749Error)
	_ errorsx.DetailsCarrier    = new(RFC6749Error)
)
