// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/openid4vp/dcql"
)

// Result is the response of a completed transaction.
//
// A claim used to identify the End-User must be stable, locally unique and never reassigned by its Credential Issuer,
// and is only meaningful together with the identity of that Issuer, so that a credential from another Issuer cannot
// assert the same subject (OpenID4VP 1.0 Section 14.4). For the x5c mechanism that identity is the leaf of
// Presentation.IssuerCertificates; Presentation.ClaimedIssuer is unauthenticated and counts only when
// Presentation.IssuerBound is set. The login decision belongs to the application.
type Result struct {
	// Query is the DCQL query of the request.
	Query *dcql.Query

	// Presentations are the accepted presentations by Credential Query id. Presentation.Credential is nil.
	Presentations map[string][]*Presentation

	// Discarded are the presentations which failed validation or the policy. OpenID4VP 1.0 Section 8.6.
	Discarded []*Discarded

	// Context is the opaque application data of TransactionParams.
	Context json.RawMessage
}

// RejectedError is returned by Complete and CompleteDCAPI when the Verifier rejected the response. Reason is fixed
// text naming the cause and carries no response value. From CompleteDCAPI it also wraps the cause, for the application
// to log; the cause is never stored.
type RejectedError struct {
	Reason string

	// Discarded are the presentations which failed validation or the policy, when they caused the rejection.
	// OpenID4VP 1.0 Section 8.6.
	Discarded []*Discarded

	cause error
}

// Error implements error.
func (e *RejectedError) Error() string {
	return "openid4vp response was rejected: " + strings.TrimPrefix(e.Reason, "openid4vp ")
}

// Unwrap returns ErrResponse and the cause, when there is one.
func (e *RejectedError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrResponse}
	}

	return []error{ErrResponse, e.cause}
}

// Status returns the status of the transaction identified by transactionID. An unknown or expired transaction, or
// one already completed, gives ErrTransactionNotFound. A cross-device frontend, which receives no redirect, polls it.
// OpenID4VP 1.0 Section 13.3 step 8.
func (v *Verifier) Status(ctx context.Context, transactionID string) (status Status, err error) {
	var record *Transaction

	if record, err = v.transaction(ctx, transactionID); err != nil {
		return "", err
	}

	return record.Status, nil
}

// Complete returns the response of the transaction identified by transactionID and deletes the transaction. Call it
// only with the transaction ID kept in the session of the End-User who started the transaction, and the response
// code from the redirect which reached that session; this binds the response to the session and is what HAIP 1.0
// Section 5.1 requires (OpenID4VP 1.0 Section 13.3 and Section 14.2).
//
// The cross-device flow issues no response code and Complete accepts it without one, so its response is not bound
// to the browser session and session fixation is not prevented (OpenID4VP 1.0 Section 14.2).
//
// Complete gives ErrTransactionNotFound for an unknown, expired or completed transaction, ErrTransactionState for a
// FlowDCAPI transaction, which only CompleteDCAPI completes, ErrTransactionPending before the response, and
// ErrResponseCode for a missing or wrong response code, in which case the response stays for the right caller until
// expiry. It returns the Wallet's error response as *WalletError and a rejected response
// as *RejectedError, with the discards which caused it.
func (v *Verifier) Complete(ctx context.Context, transactionID, responseCode string) (result *Result, err error) {
	var record *Transaction

	if record, err = v.transaction(ctx, transactionID); err != nil {
		return nil, err
	}

	// OpenID4VP 1.0 Appendix A.4.
	// ASVS v5.0.0-2.3.1: a flow must run in its expected order, so a transaction of the browser API is not completed
	// here.
	if record.Flow == FlowDCAPI {
		return nil, fmt.Errorf("%w: a digital credentials api transaction is completed by CompleteDCAPI", ErrTransactionState)
	}

	// ASVS v5.0.0-2.3.1: a flow must run in its expected order, so there is no result before the response.
	if record.Status != StatusResponded {
		return nil, ErrTransactionPending
	}

	var signature string

	if responseCode != "" {
		signature = Signature(responseCode)
	}

	// OpenID4VP 1.0 Section 14.2 and Section 14.3.3.
	// ASVS v5.0.0-10.1.2, v5.0.0-15.4.2: a response must come from the flow the same session started, so the response
	// code must match, and it is checked and consumed in one atomic operation.
	if record, err = v.Store.ConsumeVPTransaction(ctx, record.IDSignature, signature); err != nil {
		return nil, err
	}

	outcome := record.Outcome

	switch {
	case outcome == nil:
		return nil, fmt.Errorf("%w: the responded transaction has no outcome", ErrTransactionState)
	case outcome.WalletError != nil:
		return nil, outcome.WalletError
	case outcome.Rejected != "":
		return nil, &RejectedError{Reason: outcome.Rejected, Discarded: outcome.Discarded}
	}

	return &Result{Query: record.Query, Presentations: outcome.Presentations, Discarded: outcome.Discarded, Context: record.Context}, nil
}

// transaction returns the unexpired transaction identified by transactionID.
func (v *Verifier) transaction(ctx context.Context, transactionID string) (record *Transaction, err error) {
	if v.Store == nil {
		return nil, fmt.Errorf("%w: the store is missing", ErrInvalidConfig)
	}

	if transactionID == "" {
		return nil, ErrTransactionNotFound
	}

	// ASVS v5.0.0-11.4.3: the identifier is a secret, so it is looked up by its SHA-256 digest and never stored.
	if record, err = v.Store.GetVPTransaction(ctx, Signature(transactionID)); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-2.3.1: a flow must complete within its lifetime, so an expired transaction is not found.
	if !clock.GetClock(ctx, v.Config.Clock).NowUTC().Before(record.ExpiresAt) {
		return nil, ErrTransactionNotFound
	}

	return record, nil
}
