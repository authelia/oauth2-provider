// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package transaction

import (
	"context"
)

// Transactional has the method set of storage.Transactional.
type Transactional interface {
	// BeginTX begins a transaction and returns a context which carries it.
	BeginTX(ctx context.Context) (context.Context, error)
	// Commit commits the transaction carried by the context.
	Commit(ctx context.Context) error
	// Rollback rolls back the transaction carried by the context.
	Rollback(ctx context.Context) error
}

type joinableKey struct{}

// JoinOrBegin implements storage.JoinOrBeginTx, which documents it.
func JoinOrBegin(ctx context.Context, storage any) (txCtx context.Context, owned bool, err error) {
	txnStorage, transactional := storage.(Transactional)
	if !transactional {
		return ctx, true, nil
	}

	if joinable, _ := ctx.Value(joinableKey{}).(bool); joinable {
		return ctx, false, nil
	}

	// ASVS v5.0.0-2.3.3: A business operation succeeds as a whole or is rolled back. It runs in a transaction when the
	// storage of the application implements Transactional, and without one otherwise.
	if txCtx, err = txnStorage.BeginTX(ctx); err != nil {
		return ctx, false, err
	}

	return context.WithValue(txCtx, joinableKey{}, true), true, nil
}

// Commit commits the transaction of ctx when storage implements Transactional.
func Commit(ctx context.Context, storage any) error {
	// ASVS v5.0.0-2.3.3: A business operation succeeds as a whole. Its changes take effect together when the storage is
	// Transactional.
	if txnStorage, transactional := storage.(Transactional); transactional {
		return txnStorage.Commit(ctx)
	}

	return nil
}

// Rollback rolls back the transaction of ctx when storage implements Transactional.
func Rollback(ctx context.Context, storage any) error {
	// ASVS v5.0.0-2.3.3: A business operation which fails is rolled back to the previous state when the storage is
	// Transactional.
	if txnStorage, transactional := storage.(Transactional); transactional {
		return txnStorage.Rollback(ctx)
	}

	return nil
}
