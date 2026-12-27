// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialOffer is the Credential Offer object.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
type CredentialOffer struct {
	CredentialIssuer           string                 `json:"credential_issuer"`
	CredentialConfigurationIDs []string               `json:"credential_configuration_ids"`
	Grants                     *CredentialOfferGrants `json:"grants,omitempty"`
}

// CredentialOfferGrants is the 'grants' member of a Credential Offer.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
type CredentialOfferGrants struct {
	AuthorizationCode *CredentialOfferAuthorizationCodeGrant `json:"authorization_code,omitempty"`
	PreAuthorizedCode *CredentialOfferPreAuthorizedCodeGrant `json:"urn:ietf:params:oauth:grant-type:pre-authorized_code,omitempty"`
}

// CredentialOfferAuthorizationCodeGrant is the 'authorization_code' grant of a Credential Offer.
type CredentialOfferAuthorizationCodeGrant struct {
	IssuerState string `json:"issuer_state"`
}

// CredentialOfferPreAuthorizedCodeGrant is the pre-authorized code grant of a Credential Offer.
type CredentialOfferPreAuthorizedCodeGrant struct {
	PreAuthorizedCode string                 `json:"pre-authorized_code"`
	TxCode            *CredentialOfferTxCode `json:"tx_code,omitempty"`
}

// CredentialOfferTxCode describes the 'tx_code' the end user is given out of band.
type CredentialOfferTxCode struct {
	InputMode   string `json:"input_mode,omitempty"`
	Length      int    `json:"length,omitempty"`
	Description string `json:"description,omitempty"`
}

// CredentialOfferParams is the Credential Offer the application creates with NewCredentialOffer.
type CredentialOfferParams struct {
	// ConfigurationIDs is the offered credential configuration identifiers, which must be distinct and in the
	// Credential Issuer metadata.
	ConfigurationIDs []string

	// AuthorizationCode offers the authorization code grant with an 'issuer_state'.
	AuthorizationCode bool

	// PreAuthorizedCode offers the pre-authorized code grant.
	PreAuthorizedCode bool

	// TxCode selects whether the pre-authorized code requires a 'tx_code'. Nil requires one. An offer without one
	// can be redeemed by whoever sees it.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
	TxCode *bool

	// TxCodeDescription is the 'tx_code' description, at most 300 characters. It is ignored when TxCode is false.
	TxCodeDescription string

	// Scopes is the scopes other than credential scopes granted with the pre-authorized code, such as
	// 'offline_access'. None may be the scope of a credential configuration.
	Scopes []string

	// ClientID restricts the offer to a client when it is not empty.
	ClientID string

	// Subject restricts the offer to an end user when it is not empty. It is never used as the identity of the end
	// user at the authorization endpoint. With PreAuthorizedCode it must be the subject of Session.
	Subject string

	// Session is the session of the pre-authorized grant, which carries the end user the credentials are issued to.
	// Required with PreAuthorizedCode.
	Session Session
}

// CredentialOfferResult is a created Credential Offer.
type CredentialOfferResult struct {
	// Offer is the Credential Offer object.
	Offer *CredentialOffer

	// ByValueURI is the Credential Offer URI carrying the offer by value.
	ByValueURI string

	// ByReferenceURI is the Credential Offer URI carrying the offer by reference, empty when
	// CredentialIssuerConfig.CredentialOfferEndpoint is not configured.
	ByReferenceURI string

	// TxCode is the 'tx_code' to give the end user out of band, empty when none is required.
	TxCode string
}

// NewCredentialOffer creates and stores a Credential Offer, and returns it with its Credential Offer URIs. The
// storage must implement CredentialOfferStorage. The pre-authorized code grant is offered only when
// CredentialIssuerConfig.PreAuthorizedCode is on. Its code is single use and expires with the offer, and unless
// CredentialOfferParams.TxCode opts out it requires a numeric 'tx_code', which is returned once in
// CredentialOfferResult.TxCode for the application to give the end user over another channel than the offer, and of
// which only a signature is stored.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
func (f *Fosite) NewCredentialOffer(ctx context.Context, params *CredentialOfferParams) (result *CredentialOfferResult, err error) {
	var config *CredentialIssuerConfig

	if config, err = f.credentialOfferIssuer(ctx); err != nil {
		return nil, err
	}

	if err = validateCredentialOfferParams(config, params); err != nil {
		return nil, err
	}

	storage, ok := f.Store.(CredentialOfferStorage)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement oauth2.CredentialOfferStorage."))
	}

	if config.Strategy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	// ASVS v5.0.0-6.5.5: An out-of-band code must expire within 10 minutes. The default is 5 minutes, and a longer
	// OfferLifespan does not meet this.
	state := &CredentialOfferState{
		ConfigurationIDs: slices.Clone(params.ConfigurationIDs),
		Scopes:           slices.Clone(params.Scopes),
		ClientID:         params.ClientID,
		Subject:          params.Subject,
		ExpiresAt:        GetClock(ctx, f.Config).NowUTC().Add(positiveOr(config.OfferLifespan, defaultCredentialOfferLifespan)),
	}

	if state.ID, err = newCredentialOfferID(); err != nil {
		return nil, err
	}

	offer := &CredentialOffer{
		CredentialIssuer:           f.Config.GetIssuer(ctx),
		CredentialConfigurationIDs: slices.Clone(params.ConfigurationIDs),
		Grants:                     &CredentialOfferGrants{},
	}

	if params.AuthorizationCode {
		var issuerState string

		// ASVS v5.0.0-11.5.1: A value which must not be guessed needs at least 128 random bits. The issuer state of the
		// default strategy has 256 bits, and only its signature is stored.
		if issuerState, state.IssuerStateSignature, err = config.Strategy.NewCredentialOfferHandle(ctx); err != nil {
			return nil, credentialStrategyError(err)
		}

		offer.Grants.AuthorizationCode = &CredentialOfferAuthorizationCodeGrant{IssuerState: issuerState}
	}

	var (
		requester Requester
		txCode    string
	)

	if params.PreAuthorizedCode {
		if requester, txCode, err = f.newCredentialOfferPreAuthorizedCode(ctx, config, params, state, offer); err != nil {
			return nil, err
		}
	}

	var data []byte

	if data, err = json.Marshal(offer); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	result = &CredentialOfferResult{
		Offer:      offer,
		ByValueURI: credentialOfferURI(credentialOfferParameterValue, string(data)),
		TxCode:     txCode,
	}

	// OpenID4VCI 1.0 Section 4.1.3.
	if config.CredentialOfferEndpoint != "" {
		// MISS ASVS v5.0.0-14.2.4: Sensitive data must have controls such as encryption for its protection level. The
		// offer is stored as it is sent, with the issuer state and the pre-authorized code in plain text, as it is
		// served by reference. It is only stored when CredentialOfferEndpoint is set, which is not the default.
		state.OfferJSON = data
		result.ByReferenceURI = credentialOfferURI(credentialOfferParameterReference, strings.TrimSuffix(config.CredentialOfferEndpoint, "/")+"/"+state.ID)
	}

	if err = storage.CreateCredentialOfferSession(ctx, state, requester); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return result, nil
}

// NewCredentialOfferResponse returns the Credential Offer with the identifier the application routed from the
// 'credential_offer_uri'. The endpoint accepts only GET, and an unknown, expired or used offer is not found.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.3
func (f *Fosite) NewCredentialOfferResponse(ctx context.Context, r *http.Request, id string) (offer *CredentialOffer, err error) {
	var config *CredentialIssuerConfig

	if provider, ok := f.Config.(CredentialIssuerConfigProvider); ok {
		config = provider.GetCredentialIssuerConfig(ctx)
	}

	if config == nil || config.CredentialOfferEndpoint == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer Endpoint is not available.").WithCode(http.StatusNotFound))
	}

	// ASVS v5.0.0-4.1.4: Only the supported HTTP method may be used.
	if r.Method != http.MethodGet {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The HTTP method must be 'GET'.").WithDebugf("The HTTP method is '%s'.", r.Method).WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodGet))
	}

	storage, ok := f.Store.(CredentialOfferStorage)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement oauth2.CredentialOfferStorage."))
	}

	var state *CredentialOfferState

	if state, err = storage.GetCredentialOfferSession(ctx, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errCredentialOfferNotFound(err)
		}

		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-6.5.1, v5.0.0-6.5.5: An out-of-band code must be used once and expire. An expired or used offer is no
	// longer served.
	if !credentialOfferServable(state, GetClock(ctx, f.Config).NowUTC()) {
		return nil, errCredentialOfferNotFound(ErrNotFound)
	}

	offer = &CredentialOffer{}

	if err = json.Unmarshal(state.OfferJSON, offer); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return offer, nil
}

// CredentialOfferForAuthorizeRequest returns the Credential Offer named by the 'issuer_state' of an authorization
// request, for the consent page, or nil when the request carries no 'issuer_state'. It does not check whether the offer
// has expired or its 'issuer_state' has been used, which the authorization request validation does, and the returned
// state carries neither the signatures nor the offer object. The offer context must never be used as the identity of
// the end user.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
func (f *Fosite) CredentialOfferForAuthorizeRequest(ctx context.Context, requester AuthorizeRequester) (state *CredentialOfferState, err error) {
	value := requester.GetRequestForm().Get(consts.FormParameterIssuerState)
	if value == "" {
		return nil, nil
	}

	var config *CredentialIssuerConfig

	if config, err = f.credentialOfferIssuer(ctx); err != nil {
		return nil, err
	}

	storage, ok := f.Store.(CredentialOfferStorage)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement oauth2.CredentialOfferStorage."))
	}

	if config.Strategy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var signature string

	if signature, err = config.Strategy.CredentialOfferHandleSignature(ctx, value); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'issuer_state' parameter is invalid.").WithWrap(err))
		}

		return nil, credentialStrategyError(err)
	}

	if state, err = storage.GetCredentialOfferSessionByIssuerState(ctx, signature); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'issuer_state' parameter is invalid.").WithWrap(err))
		}

		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	state = state.Clone()
	// ASVS v5.0.0-15.3.1: Only the required data may be returned. The signatures and the offer, which has secrets, are
	// removed.
	state.IssuerStateSignature = ""
	state.PreAuthorizedCodeSignature = ""
	state.TxCodeSignature = ""
	state.OfferJSON = nil

	return state, nil
}

// newCredentialOfferPreAuthorizedCode adds the pre-authorized code grant to the offer and its state, and returns the
// request of the grant and the 'tx_code' when one is required.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
func (f *Fosite) newCredentialOfferPreAuthorizedCode(ctx context.Context, config *CredentialIssuerConfig, params *CredentialOfferParams, state *CredentialOfferState, offer *CredentialOffer) (requester Requester, txCode string, err error) {
	grant := &CredentialOfferPreAuthorizedCodeGrant{}

	// ASVS v5.0.0-11.5.1: A value which must not be guessed needs at least 128 random bits. The pre-authorized code of
	// the default strategy has 256 bits.
	if grant.PreAuthorizedCode, state.PreAuthorizedCodeSignature, err = config.Strategy.NewCredentialOfferHandle(ctx); err != nil {
		return nil, "", credentialStrategyError(err)
	}

	// OpenID4VCI 1.0 Section 13.6.
	// ASVS v5.0.0-6.6.2: An out-of-band code must be bound to its request. The transaction code protects an offer which
	// was intercepted, and is required unless the caller sets TxCode to false.
	if params.TxCode == nil || *params.TxCode {
		strategy, ok := config.Strategy.(CredentialOfferTxCodeStrategy)
		if !ok {
			return nil, "", errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer strategy does not implement oauth2.CredentialOfferTxCodeStrategy."))
		}

		length := config.TxCodeLength

		// OpenID4VCI 1.0 Section 13.6.
		// ASVS v5.0.0-6.5.4: An out-of-band code needs 20 bits of entropy, which 6 digits are accepted for. The default
		// is 6 digits. TxCodeLength also permits 4 and 5, which do not meet this.
		if length < credentialOfferTxCodeMinLength {
			return nil, "", errorsx.WithStack(ErrServerError.WithDebugf("The Credential Offer 'tx_code' length %d must be %d or greater.", length, credentialOfferTxCodeMinLength))
		}

		if txCode, err = newCredentialOfferTxCode(length); err != nil {
			return nil, "", err
		}

		var signatures []string

		// ASVS v5.0.0-11.4.1: Only approved hash functions may be used. The transaction code is stored as an HMAC under
		// a key of the global secret, bound to its pre-authorized code, so it can not be guessed offline without that
		// secret.
		if signatures, err = strategy.CredentialOfferTxCodeSignatures(ctx, state.PreAuthorizedCodeSignature, txCode); err != nil {
			return nil, "", credentialStrategyError(err)
		}

		if len(signatures) == 0 || signatures[0] == "" {
			return nil, "", errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer strategy returned no 'tx_code' signature."))
		}

		state.TxCodeSignature = signatures[0]

		grant.TxCode = &CredentialOfferTxCode{InputMode: credentialOfferTxCodeInputModeNumeric, Length: length, Description: params.TxCodeDescription}
	}

	request := NewRequest()

	request.RequestedAt = GetClock(ctx, f.Config).NowUTC()
	request.Client = &DefaultClient{ID: params.ClientID}
	request.Session = params.Session.Clone()

	for _, id := range params.ConfigurationIDs {
		if scope := config.Configuration(id).Scope; scope != "" {
			request.AppendRequestedScope(scope)
		}
	}

	for _, scope := range params.Scopes {
		request.AppendRequestedScope(scope)
	}

	state.RequestID = request.GetID()

	offer.Grants.PreAuthorizedCode = grant

	return request, txCode, nil
}

func (f *Fosite) credentialOfferIssuer(ctx context.Context) (config *CredentialIssuerConfig, err error) {
	if provider, ok := f.Config.(CredentialIssuerConfigProvider); ok {
		config = provider.GetCredentialIssuerConfig(ctx)
	}

	if err = ValidateCredentialIssuerConfig(f.Config.GetIssuer(ctx), config); err != nil {
		return nil, err
	}

	return config, nil
}

func validateCredentialOfferParams(config *CredentialIssuerConfig, params *CredentialOfferParams) (err error) {
	if params == nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer has no parameters."))
	}

	// OpenID4VCI 1.0 Section 4.1.1.
	if len(params.ConfigurationIDs) == 0 {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer must offer at least one credential configuration."))
	}

	for i, id := range params.ConfigurationIDs {
		if slices.Contains(params.ConfigurationIDs[:i], id) {
			return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer must not offer a credential configuration more than once.").WithDebugf("The credential configuration '%s' is offered more than once.", id))
		}

		// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only a configured credential configuration can
		// be offered.
		if config.Configuration(id) == nil {
			return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer offers an unknown credential configuration.").WithDebugf("The credential configuration '%s' is unknown.", id))
		}
	}

	if !params.AuthorizationCode && !params.PreAuthorizedCode {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer must offer at least one grant."))
	}

	// OpenID4VCI 1.0 Section 4.1.1.
	// ASVS v5.0.0-2.2.1: Input must be within its limits. The description has a maximum length.
	if utf8.RuneCountInString(params.TxCodeDescription) > credentialOfferTxCodeDescriptionMaxLength {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'tx_code' description must not exceed %d characters.", credentialOfferTxCodeDescriptionMaxLength))
	}

	if !params.PreAuthorizedCode {
		return nil
	}

	return validateCredentialOfferPreAuthorizedParams(config, params)
}

func validateCredentialOfferPreAuthorizedParams(config *CredentialIssuerConfig, params *CredentialOfferParams) (err error) {
	// OpenID4VCI 1.0 Section 3.5.
	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. The pre-authorized code grant is refused
	// unless PreAuthorizedCode is set, which is not the default.
	if !config.PreAuthorizedCode {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The pre-authorized code grant is not enabled."))
	}

	if params.Session == nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The pre-authorized code grant requires a session."))
	}

	// ASVS v5.0.0-2.2.3: Combined values must be consistent. The subject of the offer must be the subject of the
	// session.
	if params.Subject != "" && params.Session.GetSubject() != params.Subject {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The subject of the pre-authorized code grant session must be the subject of the Credential Offer."))
	}

	for _, scope := range params.Scopes {
		if scope == "" || strings.ContainsFunc(scope, unicode.IsSpace) {
			return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer scopes must not be empty or contain whitespace."))
		}

		// ASVS v5.0.0-8.2.1: Access must be granted explicitly. The scope of a credential can not be added without
		// offering that credential.
		if config.ConfigurationByScope(scope) != nil {
			return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer scopes must not contain the scope of a credential configuration.").WithDebugf("The scope '%s' is the scope of a credential configuration.", scope))
		}
	}

	return nil
}

// credentialOfferServable reports whether the offer can still be served by reference: it is unexpired, stored by
// reference, and has a grant left to redeem.
func credentialOfferServable(state *CredentialOfferState, now time.Time) bool {
	// ASVS v5.0.0-6.5.5: An out-of-band code must have a lifetime. An expired offer is not served.
	if !now.Before(state.ExpiresAt) || len(state.OfferJSON) == 0 {
		return false
	}

	// ASVS v5.0.0-6.5.1: An out-of-band code must be used once. An offer is not served after its codes are used.
	issuerState := state.IssuerStateSignature != "" && !state.IssuerStateConsumed
	code := state.PreAuthorizedCodeSignature != "" && !state.PreAuthorizedCodeConsumed

	return issuerState || code
}

// newCredentialOfferTxCode returns a uniformly random numeric 'tx_code' of the length.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
func newCredentialOfferTxCode(length int) (txCode string, err error) {
	digits := make([]byte, length)

	for i := range digits {
		var digit *big.Int

		// ASVS v5.0.0-6.5.3: An out-of-band code must come from a CSPRNG. Each digit is drawn uniformly with
		// crypto/rand.
		if digit, err = rand.Int(rand.Reader, credentialOfferTxCodeAlphabetSize); err != nil {
			return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
		}

		digits[i] = credentialOfferTxCodeAlphabet[digit.Int64()]
	}

	return string(digits), nil
}

func newCredentialOfferID() (id string, err error) {
	raw := make([]byte, credentialOfferIDLength)

	// ASVS v5.0.0-11.5.1: A value which must not be guessed needs at least 128 random bits. The offer identifier has
	// 256.
	if _, err = rand.Read(raw); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// credentialOfferURI returns the Credential Offer URI with the parameter percent-encoded, spaces included, as the URI
// is not a form.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1
func credentialOfferURI(parameter, value string) string {
	// ASVS v5.0.0-1.2.2: Data in a URL must be encoded for its context. The value is percent-encoded as a query
	// parameter.
	return credentialOfferURIScheme + "?" + parameter + "=" + strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

// credentialStrategyError returns an error of the CredentialIssuerStrategy which is not an *RFC6749Error as
// ErrServerError.
func credentialStrategyError(err error) error {
	if _, ok := AsRFC6749Error(err); ok {
		return err
	}

	return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
}

func errCredentialOfferNotFound(cause error) error {
	// ASVS v5.0.0-16.5.1: Error messages must be generic. Unknown, expired and used offers get the same answer.
	return errorsx.WithStack(ErrInvalidRequest.WithHint("The Credential Offer is unknown, expired, or has already been used.").WithCode(http.StatusNotFound).WithWrap(cause))
}
