// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/openid4vp/dcql"
)

// DCAPIParams are the parameters of a new Digital Credentials API transaction. OpenID4VP 1.0 Appendix A.
type DCAPIParams struct {
	// Query is the DCQL query of the request. Required.
	Query *dcql.Query

	// Origin is the origin of the page which calls the Digital Credentials API, one of Config.Origins. Required.
	Origin string

	// Signed selects a signed request with the x509_hash Client Identifier, or the openid_federation one when
	// Config.AllowOpenIDFederation is set, and expected_origins, else the request is unsigned. OpenID4VP 1.0 Appendix
	// A.2 and A.3, HAIP 1.0 Section 5 and Section 5.2.
	Signed bool

	// ResponseMode is ResponseModeDCAPIJWT (default) or ResponseModeDCAPI, which requires
	// Config.AllowUnencryptedResponse. HAIP 1.0 Section 5.2.
	ResponseMode string

	// Context is opaque application data kept with the transaction.
	Context json.RawMessage
}

// DCAPIHandle is what the application receives for a new Digital Credentials API transaction.
type DCAPIHandle struct {
	// TransactionID is the secret which identifies the transaction. Keep it in the End-User's session and nowhere
	// else; only its digest is stored.
	TransactionID string

	// Protocol is the protocol member of the Digital Credentials API request: ProtocolUnsigned or ProtocolSigned.
	// OpenID4VP 1.0 Appendix A.1.
	Protocol string

	// Data is the data member of the Digital Credentials API request: the request parameters for an unsigned request,
	// or an object whose request member is the signed Request Object. OpenID4VP 1.0 Appendix A.3.
	Data json.RawMessage

	// ExpiresAt is when the transaction expires.
	ExpiresAt time.Time
}

// NewDCAPITransaction creates and stores a FlowDCAPI transaction and returns the protocol and data of the request the
// Verifier's page passes to the Digital Credentials API. OpenID4VP 1.0 Appendix A, HAIP 1.0 Section 5.2.
//
// An unsigned request carries no client_id (OpenID4VP 1.0 Appendix A.2). A signed request uses the x509_hash Client
// Identifier Prefix (HAIP 1.0 Section 5), or the openid_federation one when Config.AllowOpenIDFederation is set
// (OpenID4VP 1.0 Appendix A.2), and names the transaction's Origin in expected_origins. Neither carries
// a state or a response_uri, since the response returns through the browser (OpenID4VP 1.0 Appendix A.2 and A.4).
func (v *Verifier) NewDCAPITransaction(ctx context.Context, params *DCAPIParams) (handle *DCAPIHandle, err error) {
	config := v.Config

	if err = config.Validate(); err != nil {
		return nil, err
	}

	if err = config.validateDCAPI(); err != nil {
		return nil, err
	}

	if v.Store == nil {
		return nil, fmt.Errorf("%w: the store is missing", ErrInvalidConfig)
	}

	if params, err = config.validateDCAPIParams(params); err != nil {
		return nil, err
	}

	now := clock.GetClock(ctx, config.Clock).NowUTC()

	record := &Transaction{
		Flow:         FlowDCAPI,
		ResponseMode: params.ResponseMode,
		Origin:       params.Origin,
		Protocol:     ProtocolUnsigned,
		Query:        params.Query,
		Status:       StatusRequested,
		Context:      slices.Clone(params.Context),
		CreatedAt:    now,
		RequestedAt:  now,
		ExpiresAt:    now.Add(config.TransactionLifespan),
	}

	var identity *ClientIdentity

	if params.Signed {
		record.Protocol = ProtocolSigned

		if identity, record.ClientID, err = config.dcAPIIdentity(ctx, now); err != nil {
			return nil, err
		}
	}

	var id string

	if id, err = initializeRecord(record, false, config.ResponseEncryptionAlg); err != nil {
		return nil, err
	}

	if err = config.validateResponseKeys(record); err != nil {
		return nil, err
	}

	var data json.RawMessage

	if data, err = config.dcAPIData(ctx, identity, record, now); err != nil {
		return nil, err
	}

	if err = v.Store.CreateVPTransaction(ctx, record); err != nil {
		return nil, err
	}

	return &DCAPIHandle{TransactionID: id, Protocol: record.Protocol, Data: data, ExpiresAt: record.ExpiresAt}, nil
}

// CompleteDCAPI validates data, the data member of the DigitalCredential the Digital Credentials API returned, against
// the FlowDCAPI transaction identified by transactionID, and deletes the transaction. Call it only with the
// transaction ID kept in the session of the End-User whose page started the transaction; the browser returns the
// response to that page, which is what binds the response to the session. OpenID4VP 1.0 Appendix A.4.
//
// The data is {"response": "<JWE>"} for ResponseModeDCAPIJWT, {"vp_token": {...}} for ResponseModeDCAPI, or
// {"error": "..."} for either, with exactly one of the three members and none repeated; other members are ignored.
// An encrypted response is decrypted as in the redirect flow and needs no state, an included one is ignored. The Key
// Binding JWT audience is the Origin prefixed with origin:, with or without one trailing slash, also for a signed
// request, and never the Client Identifier.
//
// CompleteDCAPI gives ErrTransactionNotFound for an unknown, expired or completed transaction, and ErrTransactionState
// for a transaction of another flow, which is left untouched, and for a call which loses a concurrent completion of
// the same transaction; such a call may also get ErrTransactionNotFound. Any other data consumes the transaction: a
// Wallet error response returns *WalletError, and a rejected response *RejectedError with the discards which caused
// it. The PresentationPolicy runs with ctx, and may run more than once for one transaction under concurrent
// completion.
//
// A transaction whose outcome is stored but which was not consumed, as when the storage failed after storing the
// outcome, is consumed by the next call, which returns the stored outcome without validating data; its
// *RejectedError has no cause. Exactly one call returns the outcome.
func (v *Verifier) CompleteDCAPI(ctx context.Context, transactionID string, data []byte) (result *Result, err error) {
	config := v.Config

	if err = config.Validate(); err != nil {
		return nil, err
	}

	if err = config.validateDCAPI(); err != nil {
		return nil, err
	}

	var record *Transaction

	if record, err = v.transaction(ctx, transactionID); err != nil {
		return nil, err
	}

	// OpenID4VP 1.0 Appendix A.4.
	switch {
	// ASVS v5.0.0-2.3.1: a flow must run in its expected order, so a transaction of another flow is refused.
	case record.Flow != FlowDCAPI:
		return nil, fmt.Errorf("%w: the transaction is not a digital credentials api transaction", ErrTransactionState)
	case record.Status == StatusResponded:
		if record, err = v.Store.ConsumeVPTransaction(ctx, record.IDSignature, ""); err != nil {
			return nil, err
		}

		if record.Outcome == nil {
			return nil, fmt.Errorf("%w: the responded transaction has no outcome", ErrTransactionState)
		}

		return dcAPIResult(record, record.Outcome, nil)
	case record.Status != StatusRequested:
		return nil, fmt.Errorf("%w: the transaction does not await a digital credentials api response", ErrTransactionState)
	}

	now := clock.GetClock(ctx, config.Clock).NowUTC()

	outcome, cause, err := v.dcAPIOutcome(ctx, &config, record, data)
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: only one response may be accepted, so the state is checked and changed in one
	// atomic operation.
	if err = v.Store.SetVPTransactionOutcome(ctx, record.IDSignature, outcome, "", now); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: a result must only be returned once, so the transaction is consumed in one
	// atomic operation.
	if _, err = v.Store.ConsumeVPTransaction(ctx, record.IDSignature, ""); err != nil {
		return nil, err
	}

	return dcAPIResult(record, outcome, cause)
}

// dcAPIResult returns the result of a consumed FlowDCAPI transaction.
func dcAPIResult(record *Transaction, outcome *Outcome, cause error) (result *Result, err error) {
	switch {
	case outcome.WalletError != nil:
		return nil, outcome.WalletError
	case outcome.Rejected != "":
		return nil, &RejectedError{Reason: outcome.Rejected, Discarded: outcome.Discarded, cause: cause}
	}

	return &Result{Query: record.Query, Presentations: outcome.Presentations, Discarded: outcome.Discarded, Context: record.Context}, nil
}

func (c *Config) validateDCAPIParams(params *DCAPIParams) (validated *DCAPIParams, err error) {
	if params == nil {
		return nil, fmt.Errorf("%w: the parameters are missing", ErrInvalidParams)
	}

	if err = validateQueryContext(params.Query, params.Context); err != nil {
		return nil, err
	}

	// OpenID4VP 1.0 Appendix A.4.
	// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, so the origin must be a configured one.
	if !slices.Contains(c.Origins, params.Origin) {
		return nil, fmt.Errorf("%w: the origin is not a configured origin", ErrInvalidParams)
	}

	validated = new(*params)

	// HAIP 1.0 Section 5.2.
	switch validated.ResponseMode {
	case "":
		validated.ResponseMode = ResponseModeDCAPIJWT
	case ResponseModeDCAPIJWT:
	case ResponseModeDCAPI:
		// ASVS v5.0.0-14.2.3: sensitive data must not reach other parties, so an unencrypted response needs
		// AllowUnencryptedResponse, which is not the default.
		if !c.AllowUnencryptedResponse {
			return nil, fmt.Errorf("%w: the unencrypted response mode is not allowed", ErrInvalidParams)
		}
	default:
		return nil, fmt.Errorf("%w: the response mode is not supported", ErrInvalidParams)
	}

	return validated, nil
}

// dcAPIIdentity returns the identity of a signed request and its Client Identifier. HAIP 1.0 Section 5, OpenID4VP 1.0
// Appendix A.2.
func (c *Config) dcAPIIdentity(ctx context.Context, now time.Time) (identity *ClientIdentity, clientID string, err error) {
	if identity, err = c.identity(ctx); err != nil {
		return nil, "", err
	}

	switch {
	case identity.Prefix == PrefixX509Hash:
	case identity.Prefix == PrefixOpenIDFederation && c.AllowOpenIDFederation:
	default:
		return nil, "", fmt.Errorf("%w: a signed digital credentials api request requires the x509_hash client identifier prefix, or the openid_federation one when allowed", ErrInvalidParams)
	}

	if clientID, err = c.validatedClientID(identity, now); err != nil {
		return nil, "", err
	}

	return identity, clientID, nil
}

// dcAPIData is the data member of the request: the request parameters when identity is nil, else the signed Request
// Object in the request member. OpenID4VP 1.0 Appendix A.3.1 and Appendix A.3.2.1.
func (c *Config) dcAPIData(ctx context.Context, identity *ClientIdentity, record *Transaction, now time.Time) (data json.RawMessage, err error) {
	if identity == nil {
		var parameters map[string]any

		if parameters, err = c.requestParameters(record); err != nil {
			return nil, err
		}

		return json.Marshal(parameters)
	}

	// OpenID4VP 1.0 Section 5.1.
	if identity.Key.KeyID != "" && identity.Key.KeyID == record.State {
		return nil, fmt.Errorf("%w: the signing key id collides with the response encryption key id", ErrClientIdentity)
	}

	token, err := c.signedRequestObject(ctx, identity, record, "", now)
	if err != nil {
		return nil, err
	}

	return json.Marshal(map[string]string{parameterRequest: token})
}

// dcAPIOutcome reads and validates the data of a response. A refused response gives the rejected outcome and its
// cause; only an invalid configuration or transaction, or a failure of the ResponseDecryptionKeyProvider, gives an
// error.
func (v *Verifier) dcAPIOutcome(ctx context.Context, config *Config, record *Transaction, data []byte) (outcome *Outcome, cause, err error) {
	params, reason, cause := dcAPIResponseParameters(record, data, config.MaxResponseBytes, func(token string) ([]byte, error) {
		return config.decryptTransactionResponse(ctx, record, token)
	})

	switch {
	case errors.Is(cause, errDecryptionKeyProvider):
		return nil, nil, cause
	case reason != nil:
		return &Outcome{Rejected: reason.Error()}, cause, nil
	}

	if params.hasError {
		return &Outcome{WalletError: newWalletError(params.errorCode, params.errorDescription)}, nil, nil
	}

	if outcome, err = v.ValidateVPToken(ctx, record, params.vpToken); err != nil {
		if outcome == nil {
			return nil, nil, err
		}

		return outcome, err, nil
	}

	return outcome, nil, nil
}

// dcAPIResponseParameters reads the response parameters of data, decrypting the response member with decrypt, and
// returns the fixed reason of a refusal and its cause. OpenID4VP 1.0 Section 8.3, Section 8.5 and Appendix A.4.
func dcAPIResponseParameters(record *Transaction, data []byte, limit int64, decrypt func(token string) ([]byte, error)) (params *responseParameters, reason, cause error) {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a response larger than MaxResponseBytes is refused.
	if int64(len(data)) > limit {
		return nil, errResponseMalformed, fmt.Errorf("%w: the data is too large", errResponseMalformed)
	}

	members, ok := decodeDataMembers(data)
	if !ok {
		return nil, errResponseMalformed, fmt.Errorf("%w: the data is not a json object without repeated members", errResponseMalformed)
	}

	response, hasResponse := members[parameterResponse]
	vpToken, hasVPToken := members[parameterVPToken]
	code, hasError := members[parameterError]

	// ASVS v5.0.0-2.2.3: related data must be consistent, so exactly one kind of response is accepted.
	if count(hasResponse, hasVPToken, hasError) != 1 {
		return nil, errResponseMalformed, fmt.Errorf("%w: the data must carry exactly one of response, vp_token and error", errResponseMalformed)
	}

	switch {
	case hasResponse:
		var token string

		// ASVS v5.0.0-2.2.3: related data must be consistent, so the response must use the mode of the request.
		if record.ResponseMode != ResponseModeDCAPIJWT {
			return nil, errResponseMode, errResponseMode
		}

		if json.Unmarshal(response, &token) != nil {
			return nil, errResponseMalformed, fmt.Errorf("%w: the response is not a string", errResponseMalformed)
		}

		plaintext, err := decrypt(token)
		if errors.Is(err, errDecryptionKeyProvider) {
			return nil, errResponseDecryption, err
		} else if err != nil {
			return nil, errResponseDecryption, fmt.Errorf("%w: %w", errResponseDecryption, &truncatedError{err: err})
		}

		if params, err = parsePayload(plaintext); err != nil {
			return nil, errResponseMalformed, err
		}

		// OpenID4VP 1.0 Section 8.1 and Section 8.5.
		if params.hasVPToken == params.hasError {
			return nil, errResponseMalformed, fmt.Errorf("%w: the response must carry either a vp_token or an error", errResponseMalformed)
		}

		return params, nil, nil
	case hasVPToken:
		// ASVS v5.0.0-2.2.3: related data must be consistent, so an unencrypted response is refused when the request
		// asked for encryption.
		if record.ResponseMode != ResponseModeDCAPI {
			return nil, errResponseMode, errResponseMode
		}

		return &responseParameters{vpToken: vpToken, hasVPToken: true}, nil, nil
	default:
		// A Wallet unable to encrypt may send only an error response unencrypted. OpenID4VP 1.0 Section 8.3.1.
		params = &responseParameters{hasError: true}

		// OpenID4VP 1.0 Appendix A.4: the error object has the single property error.
		if json.Unmarshal(code, &params.errorCode) != nil {
			return nil, errResponseMalformed, fmt.Errorf("%w: the error is not a string", errResponseMalformed)
		}

		return params, nil, nil
	}
}

// decodeDataMembers decodes a JSON object, refusing a repeated member at any depth and trailing data.
func decodeDataMembers(data []byte) (members map[string]json.RawMessage, ok bool) {
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if strictjson.Unmarshal(data, &members) != nil || members == nil {
		return nil, false
	}

	return members, true
}

func count(values ...bool) (n int) {
	for _, value := range values {
		if value {
			n++
		}
	}

	return n
}
