// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
)

// HandleRequestObject serves the signed Request Object of a transaction at the Request URI endpoint, by GET as RFC
// 9101 or by POST with wallet_metadata and wallet_nonce (OpenID4VP 1.0 Section 5.10). The request handle is the last
// path segment of the request URL. A Request Object is served once unless Config.AllowRequestObjectRefetch is set.
//
// An unknown, expired or already fetched handle answers 404, another method 405, a malformed body, wallet_metadata or
// a wallet_nonce over 256 bytes 400, a wallet_metadata which rules out the request 400 with ErrWalletCapabilities, a
// body over 64 KiB 413, and a signing, identity or storage failure 500. Every error response has an empty body
// (OpenID4VP 1.0 Section 5.10.2); the returned error is the cause for the application to log.
func (v *Verifier) HandleRequestObject(w http.ResponseWriter, r *http.Request) (err error) {
	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached.
	w.Header().Set(headerCacheControl, valueNoStore)

	var (
		token  string
		status int
	)

	if token, status, err = v.requestObject(w, r); err != nil {
		// ASVS v5.0.0-16.5.1: the consumer must get a generic message without internal data, so an error has an empty
		// body.
		w.WriteHeader(status)

		return err
	}

	// OpenID4VP 1.0 Section 5.10.1.
	// ASVS v5.0.0-4.1.1: a response must have a Content-Type which matches its content.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	w.Header().Set(headerContentType, ContentTypeRequestObject)
	w.WriteHeader(http.StatusOK)

	_, err = w.Write([]byte(token)) //nolint:gosec // G705: a compact JWS served as application/oauth-authz-req+jwt.

	return err
}

// requestObjectForm is the body of a Request URI POST. OpenID4VP 1.0 Section 5.10.
type requestObjectForm struct {
	walletNonce string
	metadata    *walletMetadata
}

func (v *Verifier) requestObject(w http.ResponseWriter, r *http.Request) (token string, status int, err error) {
	config := v.Config

	if err = config.Validate(); err != nil {
		return "", http.StatusInternalServerError, err
	}

	if err = config.validateRedirect(); err != nil {
		return "", http.StatusInternalServerError, err
	}

	if v.Store == nil {
		return "", http.StatusInternalServerError, fmt.Errorf("%w: the store is missing", ErrInvalidConfig)
	}

	var form *requestObjectForm

	if form, status, err = readRequestObjectForm(w, r); err != nil {
		return "", status, err
	}

	ctx := r.Context()
	now := clock.GetClock(ctx, config.Clock).NowUTC()

	var record *Transaction

	if record, status, err = v.requestableTransaction(ctx, &config, r.URL.Path, now); err != nil {
		return "", status, err
	}

	if form.metadata != nil {
		if err = form.metadata.check(&config, record); err != nil {
			return "", http.StatusBadRequest, err
		}
	}

	var identity *ClientIdentity

	if identity, err = config.requestIdentity(ctx, record, now); err != nil {
		return "", http.StatusInternalServerError, err
	}

	if form.metadata != nil {
		if err = form.metadata.checkSigningAlgorithm(identity.Key.Algorithm); err != nil {
			return "", http.StatusBadRequest, err
		}
	}

	if token, err = config.signedRequestObject(ctx, identity, record, form.walletNonce, now); err != nil {
		return "", http.StatusInternalServerError, err
	}

	if status, err = v.setRequested(ctx, &config, record, form.walletNonce, now); err != nil {
		return "", status, err
	}

	return token, http.StatusOK, nil
}

// readRequestObjectForm reads the method and, for POST, the form body. OpenID4VP 1.0 Section 5.10.
func readRequestObjectForm(w http.ResponseWriter, r *http.Request) (form *requestObjectForm, status int, err error) {
	form = &requestObjectForm{}

	switch r.Method {
	case http.MethodGet:
		return form, http.StatusOK, nil
	case http.MethodPost:
		break
	// ASVS v5.0.0-4.1.4: unused HTTP methods must be blocked, so only GET and POST are accepted.
	default:
		w.Header().Set(headerAllow, valueAllow)

		return nil, http.StatusMethodNotAllowed, fmt.Errorf("%w: the method is not allowed", ErrRequestObject)
	}

	// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, so only a form is accepted.
	if mediaType, _, perr := mime.ParseMediaType(r.Header.Get(headerContentType)); perr != nil || mediaType != contentTypeForm {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: the content type is not form encoded", ErrRequestObject)
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the body is limited to 64 KiB.
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	if err = r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: the body is too large", ErrRequestObject)
		}

		return nil, http.StatusBadRequest, fmt.Errorf("%w: the body is malformed", ErrRequestObject)
	}

	for _, name := range []string{parameterWalletNonce, parameterWalletMetadata} {
		values := r.PostForm[name]

		// RFC 6749 Section 3.1, OpenID4VP 1.0 Section 5.10.
		// ASVS v5.0.0-15.3.7: HTTP parameter pollution must be prevented, so a repeated parameter is refused and only
		// the body is read.
		if len(values) > 1 || (len(values) == 1 && !utf8.ValidString(values[0])) {
			return nil, http.StatusBadRequest, fmt.Errorf("%w: a parameter is repeated or not utf-8", ErrRequestObject)
		}
	}

	form.walletNonce = r.PostForm.Get(parameterWalletNonce)

	// The wallet_nonce is echoed in the Request Object and stored. OpenID4VP 1.0 Section 5.10.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a value which is echoed and stored has a length limit.
	if len(form.walletNonce) > maxWalletNonceBytes {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: the wallet_nonce is too long", ErrRequestObject)
	}

	if r.PostForm.Has(parameterWalletMetadata) {
		if form.metadata, err = parseWalletMetadata(r.PostForm.Get(parameterWalletMetadata)); err != nil {
			return nil, http.StatusBadRequest, err
		}
	}

	return form, http.StatusOK, nil
}

// requestableTransaction looks the transaction up by the last path segment and refuses one whose Request Object cannot
// be served: unknown, expired, unsigned, or already fetched without Config.AllowRequestObjectRefetch.
func (v *Verifier) requestableTransaction(ctx context.Context, config *Config, path string, now time.Time) (record *Transaction, status int, err error) {
	handle := path[strings.LastIndex(path, "/")+1:]

	if handle == "" {
		return nil, http.StatusNotFound, ErrTransactionNotFound
	}

	if record, err = v.Store.GetVPTransactionByRequestHandle(ctx, handle); err != nil {
		if errors.Is(err, ErrTransactionNotFound) {
			return nil, http.StatusNotFound, err
		}

		return nil, http.StatusInternalServerError, err
	}

	// A Digital Credentials API request has no Request URI. OpenID4VP 1.0 Appendix A.3.
	if record.Flow == FlowDCAPI {
		return nil, http.StatusNotFound, ErrTransactionNotFound
	}

	// OpenID4VP 1.0 Section 5.9.3.
	if record.RequestHandle == "" || strings.HasPrefix(record.ClientID, string(PrefixRedirectURI)+clientIDSeparator) {
		return nil, http.StatusNotFound, fmt.Errorf("%w: an unsigned request has no request object", ErrRequestObject)
	}

	// ASVS v5.0.0-2.3.1: a flow must complete within its lifetime, so an expired transaction is not found.
	if !now.Before(record.ExpiresAt) {
		return nil, http.StatusNotFound, ErrTransactionNotFound
	}

	// ASVS v5.0.0-2.3.1: a flow must run in its expected order, so a request is served once unless
	// AllowRequestObjectRefetch is on, which is not the default.
	switch {
	case record.Status == StatusCreated:
		return record, http.StatusOK, nil
	case record.Status == StatusRequested && config.AllowRequestObjectRefetch:
		return record, http.StatusOK, nil
	default:
		return nil, http.StatusNotFound, fmt.Errorf("%w: the request object was already fetched", ErrTransactionState)
	}
}

// requestIdentity fetches the identity and refuses one which is invalid, no longer yields the Client Identifier of the
// transaction, or signs with an algorithm outside Config.RequestObjectSigningAlgs.
func (c *Config) requestIdentity(ctx context.Context, record *Transaction, now time.Time) (identity *ClientIdentity, err error) {
	if identity, err = c.Identity.GetVerifierIdentity(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClientIdentity, err)
	}

	if err = identity.validate(now); err != nil {
		return nil, err
	}

	var clientID string

	if clientID, err = identity.ClientID(c.ResponseURI); err != nil {
		return nil, err
	}

	// OpenID4VP 1.0 Section 5.10.1.
	if !identity.Signed() || clientID != record.ClientID {
		return nil, fmt.Errorf("%w: the client identifier changed since the transaction was created", ErrClientIdentity)
	}

	// HAIP 1.0 Section 7.
	// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may sign a token.
	if !slices.Contains(c.RequestObjectSigningAlgs, jose.SignatureAlgorithm(identity.Key.Algorithm)) {
		return nil, fmt.Errorf("%w: the signing key algorithm is not a request object signing algorithm", ErrClientIdentity)
	}

	// OpenID4VP 1.0 Section 5.1.
	if identity.Key.KeyID != "" && identity.Key.KeyID == record.State {
		return nil, fmt.Errorf("%w: the signing key id collides with the response encryption key id", ErrClientIdentity)
	}

	return identity, nil
}

func (c *Config) signedRequestObject(ctx context.Context, identity *ClientIdentity, record *Transaction, walletNonce string, now time.Time) (token string, err error) {
	claims, err := c.requestClaims(record, walletNonce, now)
	if err != nil {
		return "", err
	}

	return signRequestObject(ctx, identity, claims)
}

// setRequested records the fetch. A concurrent fetch which won the transition is a refused second fetch, unless
// Config.AllowRequestObjectRefetch is set and the transaction is requested.
func (v *Verifier) setRequested(ctx context.Context, config *Config, record *Transaction, walletNonce string, now time.Time) (status int, err error) {
	if record.Status != StatusCreated {
		return http.StatusOK, nil
	}

	// ASVS v5.0.0-15.4.2: a check and the action which depends on it must be atomic, so the state is checked and
	// changed in one operation.
	if err = v.Store.SetVPTransactionRequested(ctx, record.IDSignature, walletNonce, now); err == nil {
		return http.StatusOK, nil
	}

	switch {
	case errors.Is(err, ErrTransactionState) && config.AllowRequestObjectRefetch:
		current, gerr := v.Store.GetVPTransaction(ctx, record.IDSignature)

		switch {
		case gerr == nil && current.Status == StatusRequested:
			return http.StatusOK, nil
		case gerr == nil, errors.Is(gerr, ErrTransactionNotFound):
			return http.StatusNotFound, err
		default:
			return http.StatusInternalServerError, gerr
		}
	case errors.Is(err, ErrTransactionState), errors.Is(err, ErrTransactionNotFound):
		return http.StatusNotFound, err
	default:
		return http.StatusInternalServerError, err
	}
}
