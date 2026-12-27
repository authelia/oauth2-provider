// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"

	"authelia.com/provider/oauth2/internal/transaction"
)

// Transactional represents a storage provider that has support for transactions should implement this interface to ensure atomicity for certain flows
// that require transactional semantics. Fosite will call these methods (when atomicity is required) if and only if the storage
// provider has implemented `Transactional`. It is expected that the storage provider will examine context for an existing transaction
// each time a database operation is to be performed.
//
// An implementation of `BeginTX` should attempt to initiate a new transaction and store that under a unique key
// in the context that can be accessible by `Commit` and `Rollback`. The "transactional aware" context will then be
// returned for further propagation, eventually to be consumed by `Commit` or `Rollback` to finish the transaction.
//
// Implementations for `Commit` & `Rollback` should look for the transaction object inside the supplied context using the same
// key used by `BeginTX`. If these methods have been called, it is expected that a txn object should be available in the provided
// context.
//
// A store MUST implement this interface for the revocation of a replayed authorization code, device code or refresh token
// to be complete, as RFC 6749 Section 4.1.2 and RFC 9700 Section 4.14.2 describe. The handlers invalidate or rotate the
// token before they write the tokens which replace it. Without a transaction a replay in that window is refused but revokes
// nothing, and the tokens written afterwards stay live. Within a transaction, an invalidation or rotation which has not
// been committed MUST NOT be visible to another request, and a concurrent update of the same token MUST either wait for it
// or fail with oauth2.ErrSerializationFailure.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
type Transactional interface {
	// BeginTX begins a transaction and returns a context which carries it.
	BeginTX(ctx context.Context) (context.Context, error)
	// Commit commits the transaction carried by the context.
	Commit(ctx context.Context) error
	// Rollback rolls back the transaction carried by the context.
	Rollback(ctx context.Context) error
}

// MaybeBeginTx is a helper function that can be used to initiate a transaction if the supplied storage
// implements the `Transactional` interface.
//
// The token endpoint handlers begin their transactions with MaybeBeginTx, and revoke the grant of a replayed code on
// the context they were called with once their own transaction has rolled back. An application which runs the token
// endpoint inside its own transaction and rolls it back on the returned error also rolls back that revocation, so the
// token endpoint should not be wrapped in one. How BeginTX treats a ctx which already carries a transaction is defined
// by the storage.
func MaybeBeginTx(ctx context.Context, storage any) (context.Context, error) {
	// the type assertion checks whether the dynamic type of `storage` implements `Transactional`.
	txnStorage, transactional := storage.(Transactional)
	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole or is rolled back. A transaction is started when the storage
	// implements Transactional. Without it each write stands alone.
	if transactional {
		return txnStorage.BeginTX(ctx)
	} else {
		return ctx, nil
	}
}

// JoinOrBeginTx begins a transaction unless ctx already carries one begun by JoinOrBeginTx, in which case it returns
// ctx unchanged and owned=false; the caller commits or rolls back only when owned is true. A transaction begun by
// MaybeBeginTx is not joined. When the storage does not implement Transactional, ctx is returned with owned=true.
//
// The joinable marker outlives the transaction: an owner MUST drop txCtx after it commits or rolls back, as a context
// derived from it would otherwise join a transaction that has ended. The marker is not tied to a storage instance, so
// a ctx carrying one joins for any storage. owned is false whenever err is non-nil.
//
// Only a token request issued internally for a stored grant, such as a CIBA push, joins it at the token endpoint
// handlers; a request received at the token endpoint begins its own transaction with MaybeBeginTx, which documents the
// consequence for the revocation of a replayed code.
func JoinOrBeginTx(ctx context.Context, storage any) (txCtx context.Context, owned bool, err error) {
	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole or is rolled back. The writes join a running transaction or
	// start one, when the storage implements Transactional.
	return transaction.JoinOrBegin(ctx, storage)
}

// MaybeCommitTx is a helper function that can be used to commit a transaction if the supplied storage
// implements the `Transactional` interface.
func MaybeCommitTx(ctx context.Context, storage any) error {
	txnStorage, transactional := storage.(Transactional)
	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole or is rolled back. The writes are committed together.
	if transactional {
		return txnStorage.Commit(ctx)
	} else {
		return nil
	}
}

// MaybeRollbackTx is a helper function that can be used to rollback a transaction if the supplied storage
// implements the `Transactional` interface.
func MaybeRollbackTx(ctx context.Context, storage any) error {
	txnStorage, transactional := storage.(Transactional)
	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole or is rolled back. The writes are undone after a failure.
	if transactional {
		return txnStorage.Rollback(ctx)
	} else {
		return nil
	}
}
