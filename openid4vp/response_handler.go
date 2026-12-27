// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
)

// HandleResponse receives the Authorization Response of a transaction at the Response URI, by POST of an
// application/x-www-form-urlencoded body (OpenID4VP 1.0 Section 8.2). An encrypted response (OpenID4VP 1.0 Section
// 8.3.1) is located by the kid of its JWE, which is the state of the transaction, and decrypted with the transaction's
// key; an unencrypted response or Wallet error response (OpenID4VP 1.0 Section 8.5) is located by its state. When
// Config.AllowOpenIDFederation is set, an encrypted response whose kid is no state is decrypted with the key of that
// kid from the ResponseDecryptionKeyProvider and located by the state of its payload, and must answer a request with
// PrefixOpenIDFederation (OpenID4VP 1.0 Section 5.9.3). The response is validated when it arrives and its outcome
// stored with the same write that erases the decryption key.
//
// A transaction accepts one response, and only once its request was delivered. A refused response which located its
// transaction is stored as the rejected outcome, so the transaction is consumed and Complete reports the rejection.
// A FlowDCAPI transaction is answered as an unknown one and is not consumed. An accepted response of the same-device
// flow, including a Wallet error, answers 200 with a redirect_uri which is the transaction's RedirectURI with a fresh
// response_code query parameter; the cross-device flow answers 200 with an empty object (OpenID4VP 1.0 Section 14.2).
//
// A refused response answers 400 with {"error":"invalid_request"}, another method 405, a body over
// Config.MaxResponseBytes 413, another content type 415, and a storage, configuration or ResponseDecryptionKeyProvider
// failure 500 with an empty body. No response echoes a request value. The returned error is the cause for the
// application to log and wraps ErrResponse for a refused response; the text of a decryption failure is cut at 256
// bytes.
func (v *Verifier) HandleResponse(w http.ResponseWriter, r *http.Request) (err error) {
	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached.
	w.Header().Set(headerCacheControl, valueNoStore)

	answer, status, err := v.response(w, r)

	switch {
	case err == nil:
		return writeResponseJSON(w, http.StatusOK, answer)
	case status == http.StatusBadRequest:
		// ASVS v5.0.0-16.5.1: the consumer must get a generic message without internal data, so every refusal has the
		// same error code.
		if werr := writeResponseJSON(w, status, &responseError{Error: errorCodeInvalidRequest}); werr != nil {
			return errors.Join(err, werr)
		}

		return err
	default:
		// ASVS v5.0.0-16.5.1: the consumer must get a generic message without internal data, so a failure has an empty
		// body.
		w.WriteHeader(status)

		return err
	}
}

// responseAnswer is the body of a successful response. OpenID4VP 1.0 Section 8.2.
type responseAnswer struct {
	RedirectURI string `json:"redirect_uri,omitempty"`
}

type responseError struct {
	Error string `json:"error"`
}

// responseParameters are the Authorization Response parameters of a form post or of a decrypted payload.
type responseParameters struct {
	vpToken          []byte
	state            string
	errorCode        string
	errorDescription string
	hasVPToken       bool
	hasError         bool
}

func (v *Verifier) response(w http.ResponseWriter, r *http.Request) (answer *responseAnswer, status int, err error) {
	config := v.Config

	if err = config.Validate(); err != nil {
		return nil, http.StatusInternalServerError, err
	}

	if err = config.validateRedirect(); err != nil {
		return nil, http.StatusInternalServerError, err
	}

	if v.Store == nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("%w: the store is missing", ErrInvalidConfig)
	}

	var form url.Values

	if form, status, err = readResponseForm(w, r, config.MaxResponseBytes); err != nil {
		return nil, status, err
	}

	ctx := r.Context()
	now := clock.GetClock(ctx, config.Clock).NowUTC()

	var (
		record    *Transaction
		plaintext []byte
	)

	if record, plaintext, status, err = v.respondingTransaction(ctx, &config, form, now); err != nil {
		return nil, status, err
	}

	params, reason, err := config.responseParametersOf(ctx, record, form, plaintext)

	switch {
	case errors.Is(err, errDecryptionKeyProvider):
		return nil, http.StatusInternalServerError, err
	case err != nil:
		return v.reject(ctx, record, &Outcome{Rejected: reason.Error()}, err, now)
	}

	var outcome *Outcome

	if params.hasError {
		outcome = &Outcome{WalletError: newWalletError(params.errorCode, params.errorDescription)}
	} else if outcome, err = v.ValidateVPToken(ctx, record, params.vpToken); err != nil {
		if outcome == nil {
			return nil, http.StatusInternalServerError, err
		}

		return v.reject(ctx, record, outcome, fmt.Errorf("%w: %w", ErrResponse, err), now)
	}

	return v.accept(ctx, record, outcome, now)
}

// readResponseForm reads the method, the content type and the form body within limit. OpenID4VP 1.0 Section 8.2.
func readResponseForm(w http.ResponseWriter, r *http.Request, limit int64) (form url.Values, status int, err error) {
	// ASVS v5.0.0-3.5.3, v5.0.0-4.1.4: sensitive functions must use an unsafe method and unused methods must be
	// blocked, so only POST is accepted.
	if r.Method != http.MethodPost {
		w.Header().Set(headerAllow, valueAllowPost)

		return nil, http.StatusMethodNotAllowed, fmt.Errorf("%w: the method is not allowed", errResponseRequest)
	}

	// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, so only a form is accepted.
	if mediaType, _, perr := mime.ParseMediaType(r.Header.Get(headerContentType)); perr != nil || mediaType != contentTypeForm {
		return nil, http.StatusUnsupportedMediaType, fmt.Errorf("%w: the content type is not form encoded", errResponseRequest)
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the body is limited to MaxResponseBytes.
	r.Body = http.MaxBytesReader(w, r.Body, limit)

	if err = r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: the body is too large", errResponseRequest)
		}

		return nil, http.StatusBadRequest, fmt.Errorf("%w: the body is malformed", errResponseMalformed)
	}

	for _, name := range []string{parameterResponse, parameterVPToken, parameterState, parameterError, parameterErrorDescription} {
		values := r.PostForm[name]

		// RFC 6749 Section 3.1, OpenID4VP 1.0 Section 8.2.
		// ASVS v5.0.0-15.3.7: HTTP parameter pollution must be prevented, so a repeated parameter is refused and only
		// the body is read.
		if len(values) > 1 || (len(values) == 1 && !utf8.ValidString(values[0])) {
			return nil, http.StatusBadRequest, fmt.Errorf("%w: a parameter is repeated or not utf-8", errResponseMalformed)
		}
	}

	return r.PostForm, http.StatusOK, nil
}

// respondingTransaction locates the transaction by the kid of an encrypted response or the state of an unencrypted
// one, and refuses one which is expired, of FlowDCAPI, or does not await a response. An encrypted response whose kid
// is no state is decrypted with a static key, and its plaintext returned. OpenID4VP 1.0 Section 5.9.3, Section 8.3 and
// Section 14.3.2.
func (v *Verifier) respondingTransaction(ctx context.Context, config *Config, form url.Values, now time.Time) (record *Transaction, plaintext []byte, status int, err error) {
	var key string

	if form.Has(parameterResponse) {
		// OpenID4VP 1.0 Section 8.3.1.
		// ASVS v5.0.0-15.3.7: ambiguous parameters must be refused, so an encrypted response can not have others next
		// to it.
		if form.Has(parameterVPToken) || form.Has(parameterError) {
			return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: an encrypted response carries other response parameters", errResponseMalformed)
		}

		if key, err = protectedKeyID(form.Get(parameterResponse)); err != nil {
			return nil, nil, http.StatusBadRequest, err
		}
	} else if key = form.Get(parameterState); key == "" {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: the state is missing", errResponseMalformed)
	}

	record, err = v.Store.GetVPTransactionByState(ctx, key)

	switch {
	case err == nil:
	case errors.Is(err, ErrTransactionNotFound) && form.Has(parameterResponse) && config.AllowOpenIDFederation:
		if record, plaintext, status, err = v.staticKeyTransaction(ctx, config, form.Get(parameterResponse)); err != nil {
			return nil, nil, status, err
		}
	case errors.Is(err, ErrTransactionNotFound):
		return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: %w", errResponseNotFound, err)
	default:
		return nil, nil, http.StatusInternalServerError, err
	}

	// A Digital Credentials API response is returned through the browser, never to the Response URI. OpenID4VP 1.0
	// Appendix A.4.
	// ASVS v5.0.0-2.3.1: a flow must complete within its lifetime and in its own way, so an expired or browser API
	// transaction is not found.
	if record.Flow == FlowDCAPI || !now.Before(record.ExpiresAt) {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: %w", errResponseNotFound, ErrTransactionNotFound)
	}

	// The request must have been delivered, and one response is accepted. OpenID4VP 1.0 Section 5.10.
	// ASVS v5.0.0-2.3.1: a flow must run in its expected order, so one response is accepted and only after the request
	// was delivered.
	if record.Status != StatusRequested {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: %w", errResponseStatus, ErrTransactionState)
	}

	return record, plaintext, http.StatusOK, nil
}

func (v *Verifier) staticKeyTransaction(ctx context.Context, config *Config, token string) (record *Transaction, plaintext []byte, status int, err error) {
	// OpenID4VP 1.0 Section 5.9.3: the kid names a static key and the state locates the transaction.
	if plaintext, err = config.decryptStaticResponse(ctx, token); err != nil {
		if errors.Is(err, errDecryptionKeyProvider) {
			return nil, nil, http.StatusInternalServerError, err
		}

		return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: %w", errResponseNotFound, &truncatedError{err: err})
	}

	params, err := parsePayload(plaintext)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err
	}

	if params.state == "" {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: the state is missing", errResponseMalformed)
	}

	if record, err = v.Store.GetVPTransactionByState(ctx, params.state); err != nil {
		if errors.Is(err, ErrTransactionNotFound) {
			return nil, nil, http.StatusBadRequest, fmt.Errorf("%w: %w", errResponseNotFound, err)
		}

		return nil, nil, http.StatusInternalServerError, err
	}

	return record, plaintext, http.StatusOK, nil
}

// protectedKeyID reads the kid of the protected header of a compact JWE without trusting it beyond the lookup.
func protectedKeyID(token string) (kid string, err error) {
	segments := strings.Split(token, ".")

	if len(segments) != compactJWESegments {
		return "", fmt.Errorf("%w: the response is not a compact jwe", errResponseMalformed)
	}

	decoded, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return "", fmt.Errorf("%w: the jwe protected header is not base64url", errResponseMalformed)
	}

	var header struct {
		KeyID string `json:"kid"`
	}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.Unmarshal(decoded, &header); err != nil {
		return "", fmt.Errorf("%w: the jwe protected header is not a json object", errResponseMalformed)
	}

	// OpenID4VP 1.0 Section 8.3.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the key identifier has a length limit.
	if header.KeyID == "" || len(header.KeyID) > maxKeyIDBytes {
		return "", fmt.Errorf("%w: the jwe kid is missing or too long", errResponseMalformed)
	}

	return header.KeyID, nil
}

// responseParametersOf reads the response parameters for the transaction: decrypted from the JWE of an encrypted
// response, unless plaintext already holds it, else from the form. A failure returns the fixed reason to store and the
// cause.
func (c *Config) responseParametersOf(ctx context.Context, record *Transaction, form url.Values, plaintext []byte) (params *responseParameters, reason, err error) {
	if form.Has(parameterResponse) {
		// ASVS v5.0.0-2.2.3: related data must be consistent, so the response must use the mode of the request.
		if record.ResponseMode != ResponseModeDirectPostJWT {
			return nil, errResponseMode, errResponseMode
		}

		switch {
		// ASVS v5.0.0-2.2.3: related data must be consistent, so the response must be encrypted to the key of its
		// request.
		case plaintext != nil && !record.federated():
			// OpenID4VP 1.0 Section 8.3: the response is encrypted to the key the request conveyed.
			return nil, errResponseDecryption, fmt.Errorf("%w: a static key decrypted the response to a request with an ephemeral key", errResponseDecryption)
		case plaintext == nil:
			if plaintext, err = c.decryptTransactionResponse(ctx, record, form.Get(parameterResponse)); errors.Is(err, errDecryptionKeyProvider) {
				return nil, errResponseDecryption, err
			} else if err != nil {
				return nil, errResponseDecryption, fmt.Errorf("%w: %w", errResponseDecryption, &truncatedError{err: err})
			}
		}

		if params, err = parsePayload(plaintext); err != nil {
			return nil, errResponseMalformed, err
		}
	} else {
		params = parseForm(form)

		// A Wallet unable to encrypt may send only an error response unencrypted. OpenID4VP 1.0 Section 8.3.1.
		// ASVS v5.0.0-2.2.3: related data must be consistent, so an unencrypted presentation is refused when the
		// request asked for encryption.
		if params.hasVPToken && record.ResponseMode != ResponseModeDirectPost {
			return nil, errResponseMode, errResponseMode
		}
	}

	// OpenID4VP 1.0 Section 8.3 and Section 14.3.2.
	// ASVS v5.0.0-10.1.2, v5.0.0-11.2.4: a response must come from the flow which was started, so the state must match,
	// which is compared in constant time.
	if subtle.ConstantTimeCompare([]byte(params.state), []byte(record.State)) != 1 {
		return nil, errResponseState, errResponseState
	}

	// OpenID4VP 1.0 Section 8.1 and Section 8.5.
	// ASVS v5.0.0-2.2.3: related data must be consistent, so a response has either a presentation or an error.
	if params.hasVPToken == params.hasError {
		return nil, errResponseMalformed, fmt.Errorf("%w: the response must carry either a vp_token or an error", errResponseMalformed)
	}

	return params, nil, nil
}

func (c *Config) decryptTransactionResponse(ctx context.Context, record *Transaction, token string) (plaintext []byte, err error) {
	if !record.federated() {
		return decryptResponse(record, token)
	}

	return c.decryptStaticResponse(ctx, token)
}

func (c *Config) decryptStaticResponse(ctx context.Context, token string) (plaintext []byte, err error) {
	provider, ok := c.Identity.(ResponseDecryptionKeyProvider)
	if !ok {
		return nil, errNoDecryptionKey
	}

	kid, err := protectedKeyID(token)
	if err != nil {
		return nil, err
	}

	key, err := provider.GetResponseDecryptionKey(ctx, kid)

	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errDecryptionKeyProvider, err)
	case key == nil:
		return nil, errNoDecryptionKey
	case key.KeyID != kid || !key.Valid() || key.IsPublic():
		return nil, errInvalidDecryptionKey
	// ASVS v5.0.0-11.6.2: only approved algorithms may be used for key exchange, so a key for another use or algorithm
	// is refused.
	case (key.Use != "" && key.Use != keyUseEncryption) || (key.Algorithm != "" && !isResponseEncryptionAlgorithm(jose.KeyAlgorithm(key.Algorithm))):
		// OpenID4VP 1.0 Section 8.3: the JWE alg equals the alg of the key, and only ECDH-ES or an HPKE key encryption algorithm is accepted.
		return nil, errDecryptionKeyUsage
	}

	return decryptWithKey(key, token)
}

// decryptResponse decrypts an encrypted response with the key of the transaction. OpenID4VP 1.0 Section 8.3.
func decryptResponse(record *Transaction, token string) (plaintext []byte, err error) {
	if record.DecryptionKey == nil {
		return nil, fmt.Errorf("%w: the transaction has no decryption key", ErrTransactionState)
	}

	return decryptWithKey(record.DecryptionKey, token)
}

func decryptWithKey(key *jose.JSONWebKey, token string) (plaintext []byte, err error) {
	// OpenID4VP 1.0 Section 8.3, HAIP 1.0 Section 5.
	// ASVS v5.0.0-11.3.2, v5.0.0-11.6.2: only approved ciphers and key exchange may be used, so the algorithm must be
	// that of the key and the encryption AES-GCM.
	_, plaintext, err = jwt.DecryptCompactJSON(token, []jose.JSONWebKey{*key}, []jose.KeyAlgorithm{cmp.Or(jose.KeyAlgorithm(key.Algorithm), jose.ECDH_ES)}, []jose.ContentEncryption{jose.A128GCM, jose.A256GCM})

	return plaintext, err
}

// truncatedError caps the text of a cause which may quote values of the JWE header at maxCauseBytes, for logging.
type truncatedError struct {
	err error
}

// Error implements error.
func (e *truncatedError) Error() string {
	text := e.err.Error()

	// ASVS v5.0.0-1.3.3: untrusted text must be trimmed, so an error which may quote the Wallet has a length limit.
	if len(text) <= maxCauseBytes {
		return text
	}

	cut := maxCauseBytes

	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}

	return text[:cut] + "..."
}

// Unwrap returns the cause.
func (e *truncatedError) Unwrap() error {
	return e.err
}

// parsePayload reads the response parameters, which are top-level members of the decrypted payload. OpenID4VP 1.0
// Section 8.3.
func parsePayload(plaintext []byte) (params *responseParameters, err error) {
	var members map[string]json.RawMessage

	// RFC 6749 Section 3.1, OpenID4VP 1.0 Section 8.3.
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.Unmarshal(plaintext, &members); err != nil {
		return nil, fmt.Errorf("%w: the payload is not a json object without repeated members", errResponseMalformed)
	}

	params = &responseParameters{}

	params.vpToken, params.hasVPToken = members[parameterVPToken]

	_, params.hasError = members[parameterError]

	for name, target := range map[string]*string{parameterState: &params.state, parameterError: &params.errorCode, parameterErrorDescription: &params.errorDescription} {
		raw, ok := members[name]
		if !ok {
			continue
		}

		if err = json.Unmarshal(raw, target); err != nil {
			return nil, fmt.Errorf("%w: a payload member is not a string", errResponseMalformed)
		}
	}

	return params, nil
}

// parseForm reads the response parameters of an unencrypted response, where vp_token is JSON in a form value.
// OpenID4VP 1.0 Section 8.2.
func parseForm(form url.Values) (params *responseParameters) {
	params = &responseParameters{
		state:            form.Get(parameterState),
		errorCode:        form.Get(parameterError),
		errorDescription: form.Get(parameterErrorDescription),
		hasVPToken:       form.Has(parameterVPToken),
		hasError:         form.Has(parameterError),
	}

	if params.hasVPToken {
		params.vpToken = []byte(form.Get(parameterVPToken))
	}

	return params
}

// reject stores a rejected outcome without a response code, which consumes the transaction, and answers 400.
func (v *Verifier) reject(ctx context.Context, record *Transaction, outcome *Outcome, cause error, now time.Time) (answer *responseAnswer, status int, err error) {
	// ASVS v5.0.0-16.5.3: a failed validation must not fail open, so the refusal is stored and ends the transaction.
	if err = v.Store.SetVPTransactionOutcome(ctx, record.IDSignature, outcome, "", now); err != nil && !errors.Is(err, ErrTransactionState) && !errors.Is(err, ErrTransactionNotFound) {
		return nil, http.StatusInternalServerError, err
	}

	return nil, http.StatusBadRequest, cause
}

// accept stores the outcome. In the same-device flow it issues the response code, stored as its Signature, and
// returns it in the redirect_uri. OpenID4VP 1.0 Section 8.2, Section 13.3 and Section 14.2, HAIP 1.0 Section 5.1.
func (v *Verifier) accept(ctx context.Context, record *Transaction, outcome *Outcome, now time.Time) (answer *responseAnswer, status int, err error) {
	answer = &responseAnswer{}

	var signature string

	if record.Flow != FlowCrossDevice {
		var code string

		// ASVS v5.0.0-10.1.2, v5.0.0-11.5.1: a response must be bound to the session which started the flow, so a code
		// with 256 bits of entropy must return to it.
		if code, err = randomValue(); err != nil {
			return nil, http.StatusInternalServerError, err
		}

		if answer.RedirectURI, err = redirectURIWithCode(record.RedirectURI, code); err != nil {
			return nil, http.StatusInternalServerError, err
		}

		signature = Signature(code)
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: only one response may be accepted, so the state is checked and changed in one
	// atomic operation.
	if err = v.Store.SetVPTransactionOutcome(ctx, record.IDSignature, outcome, signature, now); err != nil {
		if errors.Is(err, ErrTransactionState) || errors.Is(err, ErrTransactionNotFound) {
			return nil, http.StatusBadRequest, fmt.Errorf("%w: %w", errResponseStored, err)
		}

		return nil, http.StatusInternalServerError, err
	}

	return answer, http.StatusOK, nil
}

// redirectURIWithCode appends the response_code query parameter to the redirect URI, keeping its query. OpenID4VP
// 1.0 Section 13.3.
func redirectURIWithCode(redirectURI, code string) (uri string, err error) {
	// ASVS v5.0.0-1.2.2: only safe URL schemes are permitted, so the redirect must be an https URL.
	if !isHTTPSURL(redirectURI) {
		return "", fmt.Errorf("%w: the transaction redirect uri is not an https url", ErrTransactionState)
	}

	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}

	if parsed.RawQuery != "" {
		parsed.RawQuery += "&"
	}

	// ASVS v5.0.0-1.2.2: data in a URL must be encoded for its context, so the code is URL encoded.
	parsed.RawQuery += url.Values{parameterResponseCode: {code}}.Encode()

	return parsed.String(), nil
}

// writeResponseJSON writes value as JSON without HTML escaping, so that the redirect_uri reads as sent.
func writeResponseJSON(w http.ResponseWriter, status int, value any) (err error) {
	var buffer bytes.Buffer

	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)

	if err = encoder.Encode(value); err != nil {
		w.WriteHeader(http.StatusInternalServerError)

		return err
	}

	// ASVS v5.0.0-4.1.1: a response must have a Content-Type which matches its content.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	w.Header().Set(headerContentType, contentTypeJSON)
	w.WriteHeader(status)

	_, err = w.Write(buffer.Bytes())

	return err
}
