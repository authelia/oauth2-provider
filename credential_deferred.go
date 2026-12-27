// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialIssuancePending is an error which defers the issuance of a credential, as ErrCredentialIssuancePending
// does, with the polling interval to return. A zero Interval uses the interval of the deferred transaction when it
// is polled, otherwise CredentialIssuerConfig.DeferredInterval.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
type CredentialIssuancePending struct {
	Interval time.Duration
}

// Error implements error.
func (e CredentialIssuancePending) Error() string {
	return ErrCredentialIssuancePending.Error()
}

// Is reports whether target is ErrCredentialIssuancePending.
func (e CredentialIssuancePending) Is(target error) bool {
	return target == ErrCredentialIssuancePending //nolint:errorlint // Sentinel identity is the contract of Is.
}

// DeferredCredentialTransaction is the stored state of a deferred issuance transaction. The 'transaction_id' is
// stored only as the signature of the CredentialIssuerStrategy. The transaction is bound to the request ID of the
// grant, which refreshed access tokens keep, and carries the validated holder keys so the key proofs are not
// presented again.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9
type DeferredCredentialTransaction struct {
	// Signature is the signature of the 'transaction_id'.
	Signature string

	// RequestID is the request ID of the grant the transaction is bound to.
	RequestID string

	// Subject is the subject of the session of the grant.
	Subject string

	// ConfigurationID is the identifier of the requested credential configuration.
	ConfigurationID string

	// CredentialIdentifier is the 'credential_identifier' of the Credential Request, or empty when it used
	// 'credential_configuration_id'.
	CredentialIdentifier string

	// RequestedClaims is the 'claims' member of the granted 'openid_credential' detail, or nil.
	RequestedClaims []any

	// HolderKeys is the validated public keys of the key proofs, in proof order, or nil when the configuration does
	// not require binding.
	HolderKeys []*jose.JSONWebKey

	// Interval is the polling interval returned when the transaction was created.
	Interval time.Duration

	// ExpiresAt is the instant from which the transaction is expired.
	ExpiresAt time.Time
}

// Clone returns a copy of the transaction with its own slices.
func (t *DeferredCredentialTransaction) Clone() *DeferredCredentialTransaction {
	if t == nil {
		return nil
	}

	clone := *t

	clone.RequestedClaims = slices.Clone(t.RequestedClaims)
	clone.HolderKeys = slices.Clone(t.HolderKeys)

	return &clone
}

// DeferredCredentialStorage is the storage of deferred issuance transactions, looked up by the signature of their
// 'transaction_id'. The signature comes from CredentialIssuerStrategy.CredentialOfferHandleSignature, which also signs
// Credential Offer handles, so an implementation must keep transactions in their own key space, apart from the
// 'issuer_state' and pre-authorized code signatures. An unknown signature returns an error wrapping ErrNotFound. The
// getter returns an expired transaction unchanged, and the caller checks DeferredCredentialTransaction.ExpiresAt.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9
type DeferredCredentialStorage interface {
	// CreateDeferredCredentialSession stores the transaction.
	CreateDeferredCredentialSession(ctx context.Context, transaction *DeferredCredentialTransaction) (err error)

	// GetDeferredCredentialSession returns the transaction with the signature.
	GetDeferredCredentialSession(ctx context.Context, signature string) (transaction *DeferredCredentialTransaction, err error)

	// DeleteDeferredCredentialSession deletes the transaction with the signature. Only one of concurrent calls
	// succeeds; the others return an error wrapping ErrNotFound.
	DeleteDeferredCredentialSession(ctx context.Context, signature string) (err error)
}

// DeferredCredentialDatasetProvider is implemented by a CredentialDatasetProvider which defers issuance. It is
// required for ErrCredentialIssuancePending to defer a Credential Request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9
type DeferredCredentialDatasetProvider interface {
	// GetDeferredCredentialDataset returns the Credential Dataset of the credential at index of the deferred
	// transaction, bound to holderKey, which is nil when the configuration does not require binding. It is called
	// once for each credential. ErrCredentialIssuancePending, or a CredentialIssuancePending, defers again; an
	// *RFC6749Error is returned as is and keeps the transaction; any other error is returned as
	// ErrCredentialRequestDenied and deletes the transaction. The key attestations of the Credential Request are not
	// kept with the transaction, so any decision on them belongs to the Credential Request.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.2
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
	GetDeferredCredentialDataset(ctx context.Context, transaction *DeferredCredentialTransaction, configuration *CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (dataset *CredentialDataset, err error)
}

// DeferredCredentialRequest is an authorized Deferred Credential Request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.1
type DeferredCredentialRequest struct {
	// AccessRequester is the introspected access token.
	AccessRequester AccessRequester

	// Client is the current registration of the client the access token was issued to, or nil for an anonymous
	// pre-authorized code grant.
	Client Client

	// TransactionID is the 'transaction_id' of the request.
	TransactionID string

	// Transaction is the stored transaction the 'transaction_id' names.
	Transaction *DeferredCredentialTransaction

	// ResponseEncryption is the encryption parameters of this request's response, or nil. The transaction does not
	// keep those of earlier requests.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.1
	ResponseEncryption *CredentialResponseEncryption
}

// GetKeyAttestations returns nil: key attestations are checked at the Credential Request and are not kept with the
// deferred transaction.
func (r *DeferredCredentialRequest) GetKeyAttestations() (attestations []*KeyAttestation) {
	return nil
}

// GetResponseEncryption implements CredentialResponseEncryptionRequester.
func (r *DeferredCredentialRequest) GetResponseEncryption() (encryption *CredentialResponseEncryption) {
	return r.ResponseEncryption
}

// NewDeferredCredentialRequest authorizes and validates a Deferred Credential Request. The access token is validated
// as by NewCredentialRequest, and must be from the grant the transaction is bound to and still be granted the
// credential. An unknown, expired or foreign 'transaction_id' is an ErrInvalidTransactionID. The endpoint is an
// ErrInvalidRequest with HTTP 404 unless CredentialIssuerConfig.DeferredCredentialEndpoint is configured.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
func (f *Fosite) NewDeferredCredentialRequest(ctx context.Context, r *http.Request, session Session) (request *DeferredCredentialRequest, err error) {
	// OpenID4VCI 1.0 Section 9.1.
	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: Only the supported HTTP method may be used, and a safe method must not reach
	// sensitive functionality.
	if r.Method != http.MethodPost {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("HTTP method must be 'POST'.").WithDebugf("HTTP method is '%s'.", r.Method).WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodPost))
	}

	var config *CredentialIssuerConfig

	if config, err = f.credentialIssuer(ctx); err != nil {
		return nil, err
	}

	if config.DeferredCredentialEndpoint == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The Deferred Credential Endpoint is not available.").WithCode(http.StatusNotFound))
	}

	storage, ok := f.Store.(DeferredCredentialStorage)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement DeferredCredentialStorage."))
	}

	var (
		body      []byte
		encrypted bool
		ar        AccessRequester
		client    Client
	)

	if body, encrypted, ar, client, err = f.authorizeCredentialIssuerRequest(ctx, r, session, config, config.DeferredCredentialEndpoint, config.Encryption); err != nil {
		return nil, err
	}

	var members map[string]json.RawMessage

	if members, err = credentialRequestMembers(config.Encryption, body, encrypted, "Deferred Credential Request"); err != nil {
		return nil, err
	}

	value, found, err := credentialRequestString(members, vciParameterTransactionID)

	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' parameter is required.", vciParameterTransactionID))
	}

	var encryption *CredentialResponseEncryption

	// OpenID4VCI 1.0 Section 9.1: each request supplies its own response encryption parameters.
	if encryption, err = credentialResponseEncryption(config.Encryption, members, encrypted); err != nil {
		return nil, err
	}

	var transaction *DeferredCredentialTransaction

	if transaction, err = f.deferredCredentialTransaction(ctx, config, storage, ar, value); err != nil {
		return nil, err
	}

	// OpenID4VCI 1.0 Section 9.
	if err = deferredCredentialAccess(config, ar, transaction); err != nil {
		return nil, err
	}

	return &DeferredCredentialRequest{AccessRequester: ar, Client: client, TransactionID: value, Transaction: transaction, ResponseEncryption: encryption}, nil
}

// NewDeferredCredentialResponse issues the credentials of a deferred transaction with the Credential Dataset of each
// from DeferredCredentialDatasetProvider, or defers again. Issuance and denial delete the transaction. When
// notifications are enabled a response with credentials carries a 'notification_id' bound to the grant.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
func (f *Fosite) NewDeferredCredentialResponse(ctx context.Context, request *DeferredCredentialRequest) (response *CredentialResponse, err error) {
	if request == nil || request.Transaction == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Deferred Credential Request is nil."))
	}

	var config *CredentialIssuerConfig

	if config, err = f.credentialIssuer(ctx); err != nil {
		return nil, err
	}

	storage, ok := f.Store.(DeferredCredentialStorage)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement DeferredCredentialStorage."))
	}

	provider, ok := config.Datasets.(DeferredCredentialDatasetProvider)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The credential dataset provider does not implement DeferredCredentialDatasetProvider."))
	}

	transaction := request.Transaction

	configuration := config.Configuration(transaction.ConfigurationID)
	if configuration == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' of the deferred transaction is not supported.", transaction.ConfigurationID))
	}

	var keys []*jose.JSONWebKey

	if keys, err = credentialIssuanceKeys(configuration, transaction.HolderKeys); err != nil {
		return nil, err
	}

	datasets, err := collectCredentialDatasets(keys, func(key *jose.JSONWebKey, index int) (*CredentialDataset, error) {
		return provider.GetDeferredCredentialDataset(ctx, transaction, configuration, key, index)
	})

	// OpenID4VCI 1.0 Section 9.2.
	if interval, pending := credentialIssuancePendingInterval(err); pending {
		return &CredentialResponse{TransactionID: request.TransactionID, Interval: deferredCredentialIntervalSeconds(interval, positiveOr(transaction.Interval, config.DeferredInterval))}, nil
	}

	if err != nil {
		return nil, deferredCredentialDatasetError(ctx, storage, transaction, err)
	}

	response = &CredentialResponse{}

	if response.Credentials, err = f.issueCredentials(ctx, config, configuration, keys, datasets); err != nil {
		return nil, err
	}

	if err = f.completeDeferredCredentialResponse(ctx, config, storage, request, response); err != nil {
		return nil, err
	}

	return response, nil
}

// completeDeferredCredentialResponse adds the 'notification_id' to a response with credentials, encrypts it when the
// request asks for it, then stores the notification record and deletes the transaction.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func (f *Fosite) completeDeferredCredentialResponse(ctx context.Context, config *CredentialIssuerConfig, storage DeferredCredentialStorage, request *DeferredCredentialRequest, response *CredentialResponse) (err error) {
	transaction := request.Transaction

	var record *CredentialNotificationRecord

	if response.NotificationID, record, err = f.newCredentialNotificationRecord(ctx, config, transaction.RequestID, transaction.Subject, transaction.ConfigurationID); err != nil {
		return err
	}

	// OpenID4VCI 1.0 Section 10: the response is encrypted before any state changes, so a failure keeps the transaction.
	// ASVS v5.0.0-16.5.3: Errors must fail closed. The response is encrypted before any state changes, so a failure
	// leaves the transaction usable.
	if request.ResponseEncryption != nil {
		if response.encrypted, err = encryptCredentialResponse(response, request.ResponseEncryption); err != nil {
			return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The Deferred Credential Response could not be encrypted: %s.", err))
		}
	}

	// OpenID4VCI 1.0 Section 9.2: the record is created before the transaction is deleted, so a failure keeps it.
	// ASVS v5.0.0-2.3.3: An operation must succeed as a whole or not at all. The notification record exists before the
	// transaction is consumed.
	if err = f.createCredentialNotificationRecord(ctx, config, record); err != nil {
		return err
	}

	// OpenID4VCI 1.0 Section 9.1: the 'transaction_id' is invalidated once its credentials are obtained.
	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: Check and use must be one atomic operation. The deletion consumes the
	// transaction, and a request which loses the race gets an error and no credential.
	if err = storage.DeleteDeferredCredentialSession(ctx, transaction.Signature); err != nil {
		if errors.Is(err, ErrNotFound) {
			return errorsx.WithStack(ErrInvalidTransactionID.WithHint("The 'transaction_id' is unknown, expired, or has already been used.").WithWrap(err))
		}

		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}

// deferredCredentialDatasetError deletes the transaction when err denies it, and returns err with any delete failure
// in its debug.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
func deferredCredentialDatasetError(ctx context.Context, storage DeferredCredentialStorage, transaction *DeferredCredentialTransaction, err error) error {
	if !errors.Is(err, ErrCredentialRequestDenied) {
		return err
	}

	errDelete := storage.DeleteDeferredCredentialSession(ctx, transaction.Signature)
	if errDelete == nil || errors.Is(errDelete, ErrNotFound) {
		return err
	}

	rfc := ErrorToRFC6749Error(err)

	debug := fmt.Sprintf("The deferred transaction could not be deleted: %s.", errDelete)

	if rfc.DebugField != "" {
		debug = rfc.DebugField + " " + debug
	}

	return errorsx.WithStack(rfc.WithDebug(debug))
}

// deferredCredentialTransaction returns the unexpired transaction the 'transaction_id' names, which must be bound to
// the grant of the access token.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
func (f *Fosite) deferredCredentialTransaction(ctx context.Context, config *CredentialIssuerConfig, storage DeferredCredentialStorage, ar AccessRequester, value string) (transaction *DeferredCredentialTransaction, err error) {
	if reflection.IsNil(config.Strategy) {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var signature string

	// The handle strategy is shared by Credential Offer handles and transaction IDs.
	// ASVS v5.0.0-9.1.1: A self-contained value must be authenticated before use. The default strategy verifies the MAC
	// of the handle, and only its signature is used for the lookup.
	if signature, err = config.Strategy.CredentialOfferHandleSignature(ctx, value); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errInvalidTransactionID(err, "The 'transaction_id' was not issued by the Credential Issuer.")
		}

		return nil, credentialStrategyError(err)
	}

	if transaction, err = storage.GetDeferredCredentialSession(ctx, signature); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errInvalidTransactionID(err, "The 'transaction_id' is not stored.")
		}

		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	switch {
	// ASVS v5.0.0-8.2.2: Access to data must be limited to its owner. The transaction can only be used with the grant
	// it was created for.
	case transaction.RequestID == "" || transaction.RequestID != ar.GetID():
		return nil, errInvalidTransactionID(nil, "The 'transaction_id' is bound to another grant.")
	// ASVS v5.0.0-2.3.2: Business limits must be enforced. An expired transaction is refused.
	case !GetClock(ctx, f.Config).NowUTC().Before(transaction.ExpiresAt):
		if err = storage.DeleteDeferredCredentialSession(ctx, signature); err != nil && !errors.Is(err, ErrNotFound) {
			return nil, errInvalidTransactionID(err, fmt.Sprintf("The 'transaction_id' has expired. The deferred transaction could not be deleted: %s.", err))
		}

		return nil, errInvalidTransactionID(nil, "The 'transaction_id' has expired.")
	}

	return transaction, nil
}

// deferredCredentialAccess requires the access token to still be granted the credential of the transaction.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9
func deferredCredentialAccess(config *CredentialIssuerConfig, ar AccessRequester, transaction *DeferredCredentialTransaction) (err error) {
	configuration := config.Configuration(transaction.ConfigurationID)
	if configuration == nil {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' of the deferred transaction is not supported.", transaction.ConfigurationID))
	}

	// ASVS v5.0.0-8.2.2, v5.0.0-10.3.2: Authorization must follow the access token. The configuration must still be
	// granted to the token presented.
	if transaction.CredentialIdentifier == "" {
		return credentialConfigurationScopeGranted(ar, configuration)
	}

	for _, detail := range ar.GetGrantedAuthorizationDetails() {
		if detail.Type != AuthorizationDetailsTypeOpenIDCredential {
			continue
		}

		// ASVS v5.0.0-8.2.2, v5.0.0-10.3.2: Authorization must follow the access token. The credential identifier must
		// still be granted to the token presented.
		if id, _ := detail.Extra[CredentialMemberConfigurationID].(string); id != configuration.ID || !slices.Contains(credentialIdentifiers(detail), transaction.CredentialIdentifier) {
			continue
		}

		// RFC 6749 Section 7 and OpenID4VCI 1.0 Section 5.1.2: a detail derived from a scope requires the scope.
		// ASVS v5.0.0-8.2.2, v5.0.0-10.3.2: Authorization must follow the access token. A detail derived from a scope
		// is only used while the scope is granted.
		if scope, ok := detail.Extra[CredentialMemberDerivedFromScope].(string); ok && !ar.GetGrantedScopes().Has(scope) {
			return errorsx.WithStack(errCredentialDerivedScopeNotGranted(scope, transaction.CredentialIdentifier))
		}

		return nil
	}

	return errorsx.WithStack(ErrUnknownCredentialIdentifier.WithHint("The credential identifier was not granted.").WithDebugf("The credential identifier '%s' was not granted.", transaction.CredentialIdentifier))
}

// deferCredentialRequest stores a deferred transaction for the Credential Request, bound to the request ID of its
// access token, and returns the Credential Response which defers it. Deferral requires the Deferred Credential
// Endpoint, DeferredCredentialStorage and DeferredCredentialDatasetProvider.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
func (f *Fosite) deferCredentialRequest(ctx context.Context, config *CredentialIssuerConfig, request CredentialRequester, configuration *CredentialConfiguration, interval time.Duration) (response *CredentialResponse, err error) {
	storage, ok := f.Store.(DeferredCredentialStorage)

	_, deferred := config.Datasets.(DeferredCredentialDatasetProvider)

	ar := request.GetAccessRequester()

	switch {
	case config.DeferredCredentialEndpoint == "":
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The credential dataset provider deferred issuance but the Deferred Credential Endpoint is not configured."))
	case !ok:
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The credential dataset provider deferred issuance but the storage does not implement DeferredCredentialStorage."))
	case !deferred:
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The credential dataset provider deferred issuance but does not implement DeferredCredentialDatasetProvider."))
	case reflection.IsNil(config.Strategy):
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	// ASVS v5.0.0-16.5.3: Errors must fail closed. A transaction which can not be bound to a grant is not created.
	case reflection.IsNil(ar) || ar.GetID() == "":
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The credential dataset provider deferred issuance but the access token has no request ID."))
	}

	var value, signature string

	// ASVS v5.0.0-11.5.1: A value which must not be guessed needs at least 128 random bits. The handle of the default
	// strategy has 256 bits, and only its signature is stored.
	if value, signature, err = config.Strategy.NewCredentialOfferHandle(ctx); err != nil {
		return nil, credentialStrategyError(err)
	}

	interval = positiveOr(interval, positiveOr(config.DeferredInterval, defaultDeferredCredentialInterval))

	// ASVS v5.0.0-2.3.2: Business limits must be enforced. A transaction always expires, also when no lifespan is
	// configured.
	transaction := &DeferredCredentialTransaction{
		Signature:            signature,
		RequestID:            ar.GetID(),
		ConfigurationID:      configuration.ID,
		CredentialIdentifier: request.GetCredentialIdentifier(),
		RequestedClaims:      request.GetRequestedClaims(),
		HolderKeys:           request.GetHolderKeys(),
		Interval:             interval,
		ExpiresAt:            GetClock(ctx, f.Config).NowUTC().Add(positiveOr(config.DeferredLifespan, defaultDeferredCredentialLifespan)),
	}

	if session := ar.GetSession(); !reflection.IsNil(session) {
		transaction.Subject = session.GetSubject()
	}

	if err = storage.CreateDeferredCredentialSession(ctx, transaction); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return &CredentialResponse{TransactionID: value, Interval: deferredCredentialIntervalSeconds(interval, 0)}, nil
}

// credentialIssuancePendingInterval reports whether err defers issuance, and the interval it sets.
func credentialIssuancePendingInterval(err error) (interval time.Duration, pending bool) {
	if err == nil || !errors.Is(err, ErrCredentialIssuancePending) {
		return 0, false
	}

	if pointer, ok := errors.AsType[*CredentialIssuancePending](err); ok && pointer != nil {
		return pointer.Interval, true
	}

	if value, ok := errors.AsType[CredentialIssuancePending](err); ok {
		return value.Interval, true
	}

	return 0, true
}

// deferredCredentialIntervalSeconds returns the interval, or the fallback when it is not positive, in whole seconds
// rounded up and at least 1.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
func deferredCredentialIntervalSeconds(interval, fallback time.Duration) int64 {
	interval = positiveOr(interval, positiveOr(fallback, defaultDeferredCredentialInterval))

	return max(int64((interval+time.Second-1)/time.Second), 1)
}

func errInvalidTransactionID(cause error, debug string) error {
	// ASVS v5.0.0-16.5.1: Error messages must be generic. Unknown, expired and foreign transactions get the same
	// answer.
	rfc := ErrInvalidTransactionID.WithHint("The 'transaction_id' is unknown, expired, or has already been used.").WithDebug(debug)

	if cause != nil {
		rfc = rfc.WithWrap(cause)
	}

	return errorsx.WithStack(rfc)
}
