// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
	"time"
)

// Storage persists presentation transactions. An unknown or expired record gives ErrTransactionNotFound, which wraps
// oauth2.ErrNotFound; a record expires when the time of the storage is not before its ExpiresAt. Every record given to
// or returned by a method is a copy sharing no memory with the stored one, and must survive a JSON round trip.
//
// A record holds a private decryption key until the response arrives and the End-User's disclosed claims afterwards.
// Implementations protect records at rest, the private key above all, never log them, and purge expired records. A
// production store indexes the lookups by request handle and by state; the in-memory stores of this module scan.
type Storage interface {
	// CreateVPTransaction stores a new record. Atomic; ErrTransactionConflict when its IDSignature, State or non-empty
	// RequestHandle is held by another unexpired record. A record for an unsigned request has no RequestHandle.
	CreateVPTransaction(ctx context.Context, record *Transaction) (err error)

	// GetVPTransaction returns the record by IDSignature.
	GetVPTransaction(ctx context.Context, idSignature string) (record *Transaction, err error)

	// GetVPTransactionByRequestHandle returns the record by RequestHandle; an empty handle never matches.
	GetVPTransactionByRequestHandle(ctx context.Context, handle string) (record *Transaction, err error)

	// GetVPTransactionByState returns the record by State.
	GetVPTransactionByState(ctx context.Context, state string) (record *Transaction, err error)

	// SetVPTransactionRequested moves StatusCreated to StatusRequested and records the wallet_nonce and the time.
	// Atomic; ErrTransactionState from any other status.
	SetVPTransactionRequested(ctx context.Context, idSignature, walletNonce string, at time.Time) (err error)

	// SetVPTransactionOutcome moves StatusRequested to StatusResponded, stores the outcome, the response code signature
	// and the time, and clears DecryptionKey. Atomic, so one response is accepted; ErrTransactionState from any other
	// status.
	SetVPTransactionOutcome(ctx context.Context, idSignature string, outcome *Outcome, responseCodeSignature string, at time.Time) (err error)

	// ConsumeVPTransaction returns and deletes a StatusResponded record. When the record holds a
	// ResponseCodeSignature the given one must match in constant time, otherwise ErrResponseCode and the record stays.
	// Atomic; ErrTransactionState from any other status.
	ConsumeVPTransaction(ctx context.Context, idSignature, responseCodeSignature string) (record *Transaction, err error)

	// DeleteVPTransaction deletes the record.
	DeleteVPTransaction(ctx context.Context, idSignature string) (err error)
}
