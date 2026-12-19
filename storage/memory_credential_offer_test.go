// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestMemoryStoreCredentialOffer(t *testing.T) {
	for _, sc := range testStoreCases[credentialOfferTestStore]() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()

			t.Run("ShouldGetByEachLookup", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				byID, errID := store.GetCredentialOfferSession(ctx, "offer")
				byState, errState := store.GetCredentialOfferSessionByIssuerState(ctx, "state-signature")
				byCode, requester, errCode := store.GetCredentialOfferSessionByPreAuthorizedCode(ctx, "code-signature", nil)

				require.NoError(t, errID)
				require.NoError(t, errState)
				require.NoError(t, errCode)

				assert.Equal(t, newCredentialOfferTestState(), byID)
				assert.Equal(t, newCredentialOfferTestState(), byState)
				assert.Equal(t, newCredentialOfferTestState(), byCode)
				assert.Nil(t, requester)
			})

			t.Run("ShouldReturnNotFoundForUnknownValues", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				_, errID := store.GetCredentialOfferSession(ctx, "other")
				_, errState := store.GetCredentialOfferSessionByIssuerState(ctx, "other")
				_, _, errCode := store.GetCredentialOfferSessionByPreAuthorizedCode(ctx, "other", nil)
				errConsumeState := store.ConsumeCredentialOfferIssuerState(ctx, "other")
				errConsumeCode := store.ConsumeCredentialOfferPreAuthorizedCode(ctx, "other")
				_, errFailure := store.ReserveCredentialOfferTxCodeAttempt(ctx, "other", 5)
				errRelease := store.ReleaseCredentialOfferTxCodeAttempt(ctx, "other")

				assert.ErrorIs(t, errID, oauth2.ErrNotFound)
				assert.ErrorIs(t, errState, oauth2.ErrNotFound)
				assert.ErrorIs(t, errCode, oauth2.ErrNotFound)
				assert.ErrorIs(t, errConsumeState, oauth2.ErrNotFound)
				assert.ErrorIs(t, errConsumeCode, oauth2.ErrNotFound)
				assert.ErrorIs(t, errRelease, oauth2.ErrNotFound)
				assert.ErrorIs(t, errFailure, oauth2.ErrNotFound)
			})

			t.Run("ShouldRefuseADuplicateOffer", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				assert.Error(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))
			})

			t.Run("ShouldConsumeTheIssuerStateOnce", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				first := store.ConsumeCredentialOfferIssuerState(ctx, "offer")
				second := store.ConsumeCredentialOfferIssuerState(ctx, "offer")

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.NoError(t, first)
				assert.ErrorIs(t, second, oauth2.ErrCredentialOfferConsumed)
				assert.True(t, actual.IssuerStateConsumed)
				assert.False(t, actual.PreAuthorizedCodeConsumed)
				assert.Equal(t, []byte(`{"credential_issuer":"https://as.example.com"}`), actual.OfferJSON)
			})

			t.Run("ShouldConsumeThePreAuthorizedCodeOnce", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				first := store.ConsumeCredentialOfferPreAuthorizedCode(ctx, "offer")
				second := store.ConsumeCredentialOfferPreAuthorizedCode(ctx, "offer")

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.NoError(t, first)
				assert.ErrorIs(t, second, oauth2.ErrCredentialOfferConsumed)
				assert.True(t, actual.PreAuthorizedCodeConsumed)
				assert.Nil(t, actual.OfferJSON)
			})

			t.Run("ShouldConsumeTheIssuerStateOnceConcurrently", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				var (
					wg       sync.WaitGroup
					consumed atomic.Int32
					refused  atomic.Int32
				)

				start := make(chan struct{})

				for range 20 {
					wg.Go(func() {
						<-start

						switch err := store.ConsumeCredentialOfferIssuerState(ctx, "offer"); {
						case err == nil:
							consumed.Add(1)
						case errors.Is(err, oauth2.ErrCredentialOfferConsumed):
							refused.Add(1)
						}
					})
				}

				close(start)
				wg.Wait()

				assert.Equal(t, int32(1), consumed.Load())
				assert.Equal(t, int32(19), refused.Load())
			})

			t.Run("ShouldConsumeThePreAuthorizedCodeOnceConcurrently", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				var (
					wg       sync.WaitGroup
					consumed atomic.Int32
					refused  atomic.Int32
				)

				start := make(chan struct{})

				for range 20 {
					wg.Go(func() {
						<-start

						switch err := store.ConsumeCredentialOfferPreAuthorizedCode(ctx, "offer"); {
						case err == nil:
							consumed.Add(1)
						case errors.Is(err, oauth2.ErrCredentialOfferConsumed):
							refused.Add(1)
						}
					})
				}

				close(start)
				wg.Wait()

				assert.Equal(t, int32(1), consumed.Load())
				assert.Equal(t, int32(19), refused.Load())
			})

			t.Run("ShouldClearTheOfferWhenTheIssuerStateOfAnOfferWithoutACodeIsConsumed", func(t *testing.T) {
				store := sc.new()

				state := newCredentialOfferTestState()
				state.PreAuthorizedCodeSignature = ""

				require.NoError(t, store.CreateCredentialOfferSession(ctx, state, nil))
				require.NoError(t, store.ConsumeCredentialOfferIssuerState(ctx, "offer"))

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.Nil(t, actual.OfferJSON)
			})

			t.Run("ShouldRefuseToConsumeAnAbsentHandle", func(t *testing.T) {
				store := sc.new()

				state := newCredentialOfferTestState()
				state.IssuerStateSignature = ""
				state.PreAuthorizedCodeSignature = ""

				require.NoError(t, store.CreateCredentialOfferSession(ctx, state, nil))

				errState := store.ConsumeCredentialOfferIssuerState(ctx, "offer")
				errCode := store.ConsumeCredentialOfferPreAuthorizedCode(ctx, "offer")

				assert.ErrorIs(t, errState, oauth2.ErrNotFound)
				assert.ErrorIs(t, errCode, oauth2.ErrNotFound)
			})

			t.Run("ShouldReserveTxCodeAttemptsUpToTheMaximum", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				first, errFirst := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 2)
				second, errSecond := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 2)
				third, errThird := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 2)
				_, errNone := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 0)

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.NoError(t, errFirst)
				assert.NoError(t, errSecond)
				assert.Equal(t, 1, first)
				assert.Equal(t, 2, second)
				assert.Zero(t, third)
				assert.ErrorIs(t, errThird, oauth2.ErrCredentialOfferTxCodeExhausted)
				assert.ErrorIs(t, errNone, oauth2.ErrCredentialOfferTxCodeExhausted)
				assert.Equal(t, 2, actual.TxCodeAttempts)
			})

			t.Run("ShouldNotReserveATxCodeAttemptOnceTheCodeIsConsumed", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				first, errFirst := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 5)

				require.NoError(t, store.ConsumeCredentialOfferPreAuthorizedCode(ctx, "offer"))

				second, errSecond := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 5)

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.NoError(t, errFirst)
				assert.Equal(t, 1, first)
				assert.Zero(t, second)
				assert.ErrorIs(t, errSecond, oauth2.ErrCredentialOfferConsumed)
				assert.Equal(t, 1, actual.TxCodeAttempts)
			})

			t.Run("ShouldReleaseATxCodeAttemptWithoutGoingBelowZero", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				_, errFirst := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 5)
				_, errSecond := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 5)

				errRelease := store.ReleaseCredentialOfferTxCodeAttempt(ctx, "offer")

				released, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				errReleaseSecond := store.ReleaseCredentialOfferTxCodeAttempt(ctx, "offer")
				errReleaseThird := store.ReleaseCredentialOfferTxCodeAttempt(ctx, "offer")

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.NoError(t, errFirst)
				assert.NoError(t, errSecond)
				assert.NoError(t, errRelease)
				assert.NoError(t, errReleaseSecond)
				assert.NoError(t, errReleaseThird)
				assert.Equal(t, 1, released.TxCodeAttempts)
				assert.Equal(t, 0, actual.TxCodeAttempts)
			})

			t.Run("ShouldReserveTxCodeAttemptsAtomically", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), nil))

				var (
					wg        sync.WaitGroup
					reserved  atomic.Int32
					exhausted atomic.Int32
				)

				for range 20 {
					wg.Go(func() {
						switch _, err := store.ReserveCredentialOfferTxCodeAttempt(ctx, "offer", 5); {
						case err == nil:
							reserved.Add(1)
						case errors.Is(err, oauth2.ErrCredentialOfferTxCodeExhausted):
							exhausted.Add(1)
						}
					})
				}

				wg.Wait()

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.Equal(t, int32(5), reserved.Load())
				assert.Equal(t, int32(15), exhausted.Load())
				assert.Equal(t, 5, actual.TxCodeAttempts)
			})

			t.Run("ShouldNotShareTheStoredState", func(t *testing.T) {
				store := sc.new()

				state := newCredentialOfferTestState()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, state, nil))

				state.ConfigurationIDs[0] = "changed"
				state.OfferJSON[0] = '['

				returned, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				returned.Scopes[0] = "changed"

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.Equal(t, newCredentialOfferTestState(), actual)
			})

			t.Run("ShouldReturnAnExpiredOfferUnchanged", func(t *testing.T) {
				store := sc.new()

				state := newCredentialOfferTestState()
				state.ExpiresAt = time.Unix(1, 0).UTC()

				require.NoError(t, store.CreateCredentialOfferSession(ctx, state, nil))

				actual, err := store.GetCredentialOfferSession(ctx, "offer")
				require.NoError(t, err)

				assert.Equal(t, state, actual)
			})

			t.Run("ShouldHydrateThePreAuthorizedRequester", func(t *testing.T) {
				store := sc.new()

				request := oauth2.NewRequest()
				request.ID = "request"
				request.SetSession(&oauth2.DefaultSession{Subject: "peter"})

				require.NoError(t, store.CreateCredentialOfferSession(ctx, newCredentialOfferTestState(), request))

				state, requester, err := store.GetCredentialOfferSessionByPreAuthorizedCode(ctx, "code-signature", &oauth2.DefaultSession{})
				require.NoError(t, err)

				assert.Equal(t, "offer", state.ID)
				assert.Equal(t, "request", requester.GetID())
				assert.Equal(t, "peter", requester.GetSession().GetSubject())
			})
		})
	}
}

type credentialOfferTestStore interface {
	oauth2.CredentialOfferStorage
}

func newCredentialOfferTestState() *oauth2.CredentialOfferState {
	return &oauth2.CredentialOfferState{
		ID:                         "offer",
		IssuerStateSignature:       "state-signature",
		PreAuthorizedCodeSignature: "code-signature",
		TxCodeSignature:            "tx-signature",
		ConfigurationIDs:           []string{"pid", "mdl"},
		Scopes:                     []string{"offline_access"},
		ClientID:                   "client",
		Subject:                    "peter",
		RequestID:                  "request",
		ExpiresAt:                  time.Unix(4102444800, 0).UTC(),
		OfferJSON:                  []byte(`{"credential_issuer":"https://as.example.com"}`),
	}
}
