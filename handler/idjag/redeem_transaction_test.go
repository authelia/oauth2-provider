// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package idjag_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

func TestRedeemHandlerConsumeTransaction(t *testing.T) {
	testCases := []struct {
		name       string
		create     error
		mark       error
		commit     error
		expected   *oauth2.RFC6749Error
		stored     int
		committed  int
		rolledBack int
	}{
		{name: "ShouldCommitOnSuccess", stored: 1, committed: 1},
		{name: "ShouldRollBackWhenTheAccessTokenIsNotStored", create: errors.New("connection reset"), rolledBack: 1},
		{name: "ShouldRollBackAReplay", mark: oauth2.ErrJTIKnown, expected: oauth2.ErrInvalidGrant, rolledBack: 1},
		{name: "ShouldReportACommitFailure", commit: errors.New("connection reset"), expected: oauth2.ErrServerError, committed: 1, rolledBack: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture, store := newTransactionalRedeemFixture(t)
			store.create, store.mark, store.commit = tc.create, tc.mark, tc.commit

			assertion := fixture.sign(t, fixture.claims(), "", "", "")

			err := fixture.redeem(t, assertion)

			switch {
			case tc.expected != nil:
				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
			case tc.create != nil:
				assert.ErrorIs(t, err, tc.create)
			default:
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			}

			assert.Equal(t, 1, store.begun)
			assert.Equal(t, tc.committed, store.committed)
			assert.Equal(t, tc.rolledBack, store.rolledBack)
			assert.Len(t, store.AccessTokens, tc.stored)

			if tc.mark == nil {
				assert.Len(t, store.IDJAGJTIs, tc.stored)
			}
		})
	}
}

func TestRedeemHandlerConsumeTransactionRetry(t *testing.T) {
	fixture, store := newTransactionalRedeemFixture(t)
	store.create = errors.New("connection reset")

	assertion := fixture.sign(t, fixture.claims(), "", "", "")

	require.ErrorIs(t, fixture.redeem(t, assertion), store.create)

	store.create = nil

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(fixture.redeem(t, assertion)))

	err := fixture.redeem(t, assertion)
	assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrInvalidGrant), "%v", oauth2.ErrorToDebugRFC6749Error(err))
	assert.Equal(t, 1, store.committed)
}

func TestRedeemHandlerConsumeTransactionConcurrent(t *testing.T) {
	fixture, store := newTransactionalRedeemFixture(t)

	assertion := fixture.sign(t, fixture.claims(), "", "", "")
	client := fixture.store.Clients[redeemClient]

	requests := []*oauth2.AccessRequest{newRedeemRequest(client, assertion, nil), newRedeemRequest(client, assertion, nil)}

	for _, request := range requests {
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(fixture.handler.HandleTokenEndpointRequest(t.Context(), request)))
	}

	errs := make([]error, len(requests))

	var wg sync.WaitGroup

	for i, request := range requests {
		wg.Go(func() {
			errs[i] = fixture.handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
		})
	}

	wg.Wait()

	var succeeded, replayed int

	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case oauth2.IsOutermostError(err, oauth2.ErrInvalidGrant):
			assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, "already redeemed")

			replayed++
		}
	}

	assert.Equal(t, 1, succeeded)
	assert.Equal(t, 1, replayed)
	assert.Equal(t, 1, store.committed)
	assert.Equal(t, 1, store.rolledBack)
}

func TestRedeemHandlerConsumeTransactionNotSingleUse(t *testing.T) {
	fixture, store := newTransactionalRedeemFixture(t)
	fixture.config.IDJAGSingleUse = false
	store.required = false

	assertion := fixture.sign(t, fixture.claims(), "", "", "")

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(fixture.redeem(t, assertion)))
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(fixture.redeem(t, assertion)))

	assert.Zero(t, store.begun)
	assert.Zero(t, store.committed)
	assert.Zero(t, store.rolledBack)
}

func newTransactionalRedeemFixture(t *testing.T) (*redeemFixture, *transactionalRedeemStorage) {
	t.Helper()

	fixture := newRedeemFixture(t, false)
	fixture.config.IDJAGSingleUse = true

	store := &transactionalRedeemStorage{MemoryStore: fixture.store, required: true}

	fixture.handler.Storage = store
	fixture.handler.AccessTokenStorage = store

	return fixture, store
}

func (f *redeemFixture) redeem(t *testing.T, assertion string) (err error) {
	t.Helper()

	request := newRedeemRequest(f.store.Clients[redeemClient], assertion, nil)

	if err = f.handler.HandleTokenEndpointRequest(t.Context(), request); err != nil {
		return err
	}

	return f.handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
}

type transactionalRedeemTx struct {
	marked  []storage.JTIMarker
	created []string
}

var errNoTransaction = errors.New("no transaction")

type transactionalRedeemTxKey struct{}

type transactionalRedeemStorage struct {
	*storage.MemoryStore

	create, mark, commit error
	required             bool

	mu                           sync.Mutex
	begun, committed, rolledBack int
}

func (s *transactionalRedeemStorage) BeginTX(ctx context.Context) (context.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.begun++

	return context.WithValue(ctx, transactionalRedeemTxKey{}, &transactionalRedeemTx{}), nil
}

func (s *transactionalRedeemStorage) Commit(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.committed++

	return s.commit
}

func (s *transactionalRedeemStorage) Rollback(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.rolledBack++

	if tx, ok := ctx.Value(transactionalRedeemTxKey{}).(*transactionalRedeemTx); ok {
		for _, marker := range tx.marked {
			delete(s.IDJAGJTIs, marker)
		}

		for _, signature := range tx.created {
			if err := s.DeleteAccessTokenSession(ctx, signature); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *transactionalRedeemStorage) MarkIDJAGUsed(ctx context.Context, issuer, jti string, exp time.Time) error {
	if s.mark != nil {
		return s.mark
	}

	tx, ok := ctx.Value(transactionalRedeemTxKey{}).(*transactionalRedeemTx)
	if !ok && s.required {
		return errNoTransaction
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.MemoryStore.MarkIDJAGUsed(ctx, issuer, jti, exp); err != nil {
		return err
	}

	if ok {
		tx.marked = append(tx.marked, storage.JTIMarker{Issuer: issuer, JTI: jti})
	}

	return nil
}

func (s *transactionalRedeemStorage) IsIDJAGUsed(ctx context.Context, issuer, jti string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.MemoryStore.IsIDJAGUsed(ctx, issuer, jti)
}

func (s *transactionalRedeemStorage) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	if s.create != nil {
		return s.create
	}

	tx, ok := ctx.Value(transactionalRedeemTxKey{}).(*transactionalRedeemTx)
	if !ok && s.required {
		return errNoTransaction
	}

	if err := s.MemoryStore.CreateAccessTokenSession(ctx, signature, request); err != nil {
		return err
	}

	if ok {
		tx.created = append(tx.created, signature)
	}

	return nil
}
