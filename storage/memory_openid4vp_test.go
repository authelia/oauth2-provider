// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/claimspath"
)

func TestStore_CreateVPTransaction(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(record *openid4vp.Transaction)
	}{
		{"ShouldConflictOnIDSignature", func(record *openid4vp.Transaction) { record.IDSignature = openid4vp.Signature("id-a") }},
		{"ShouldConflictOnRequestHandle", func(record *openid4vp.Transaction) { record.RequestHandle = "handle-a" }},
		{"ShouldConflictOnState", func(record *openid4vp.Transaction) { record.State = "state-a" }},
	}

	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					store := newStore(new(vpTestNow))
					record := newVPTestTransaction(t, "a")

					require.NoError(t, store.CreateVPTransaction(ctx, record))

					byID, errID := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))
					byHandle, errHandle := store.GetVPTransactionByRequestHandle(ctx, "handle-a")
					byState, errState := store.GetVPTransactionByState(ctx, "state-a")

					other := newVPTestTransaction(t, "b")
					tc.mutate(other)

					errConflict := store.CreateVPTransaction(ctx, other)

					_, errOther := store.GetVPTransactionByState(ctx, "state-b")
					_, errUnknownID := store.GetVPTransaction(ctx, openid4vp.Signature("id-z"))
					_, errUnknownHandle := store.GetVPTransactionByRequestHandle(ctx, "handle-z")
					_, errUnknownState := store.GetVPTransactionByState(ctx, "state-z")
					_, errEmptyHandle := store.GetVPTransactionByRequestHandle(ctx, "")

					require.NoError(t, errID)
					require.NoError(t, errHandle)
					require.NoError(t, errState)
					assert.JSONEq(t, vpJSON(t, record), vpJSON(t, byID))
					assert.JSONEq(t, vpJSON(t, record), vpJSON(t, byHandle))
					assert.JSONEq(t, vpJSON(t, record), vpJSON(t, byState))
					assert.ErrorIs(t, errConflict, openid4vp.ErrTransactionConflict)
					assert.ErrorIs(t, errOther, openid4vp.ErrTransactionNotFound)
					assert.ErrorIs(t, errUnknownID, openid4vp.ErrTransactionNotFound)
					assert.ErrorIs(t, errUnknownID, oauth2.ErrNotFound)
					assert.ErrorIs(t, errUnknownHandle, openid4vp.ErrTransactionNotFound)
					assert.ErrorIs(t, errUnknownState, openid4vp.ErrTransactionNotFound)
					assert.ErrorIs(t, errEmptyHandle, openid4vp.ErrTransactionNotFound)
				})
			}
		})
	}
}

func TestStore_CreateVPTransaction_Invalid(t *testing.T) {
	testCases := []struct {
		name   string
		record func(t *testing.T) *openid4vp.Transaction
	}{
		{"ShouldRejectNil", func(t *testing.T) *openid4vp.Transaction { return nil }},
		{"ShouldRejectNoIDSignature", func(t *testing.T) *openid4vp.Transaction {
			record := newVPTestTransaction(t, "a")
			record.IDSignature = ""

			return record
		}},
		{"ShouldRejectNoState", func(t *testing.T) *openid4vp.Transaction {
			record := newVPTestTransaction(t, "a")
			record.State = ""

			return record
		}},
	}

	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					store := newStore(new(vpTestNow))

					err := store.CreateVPTransaction(t.Context(), tc.record(t))

					assert.Error(t, err)
				})
			}
		})
	}
}

func TestStore_CreateVPTransaction_ExpiredFreesIdentifiers(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			now := vpTestNow
			store := newStore(&now)

			require.NoError(t, store.CreateVPTransaction(ctx, newVPTestTransaction(t, "a")))

			now = vpTestNow.Add(5 * time.Minute)

			err := store.CreateVPTransaction(ctx, newVPTestTransaction(t, "a"))

			assert.NoError(t, err)
		})
	}
}

func TestStore_CreateVPTransaction_NoRequestHandle(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := newStore(new(vpTestNow))
			first := newVPTestTransaction(t, "a")
			first.RequestHandle = ""
			second := newVPTestTransaction(t, "b")
			second.RequestHandle = ""

			errFirst := store.CreateVPTransaction(ctx, first)
			errSecond := store.CreateVPTransaction(ctx, second)

			_, errHandle := store.GetVPTransactionByRequestHandle(ctx, "")
			byState, errState := store.GetVPTransactionByState(ctx, "state-b")

			assert.NoError(t, errFirst)
			assert.NoError(t, errSecond)
			assert.ErrorIs(t, errHandle, openid4vp.ErrTransactionNotFound)
			require.NoError(t, errState)
			assert.Empty(t, byState.RequestHandle)
		})
	}
}

func TestStore_CopyIsolation(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := newStore(new(vpTestNow))
			record := newVPTestTransaction(t, "a")

			require.NoError(t, store.CreateVPTransaction(ctx, record))

			record.Query.Credentials[0].ID = "mutated"
			record.Context[0] = '['
			record.DecryptionKey.KeyID = "mutated"
			record.Outcome.Presentations["pid"][0].Claims["given_name"] = "mutated"

			returned, err := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))
			require.NoError(t, err)

			returned.Query.Credentials[0].ID = "mutated"
			returned.Context[0] = '['
			returned.DecryptionKey.KeyID = "mutated"
			returned.Outcome.Presentations["pid"][0].Claims["given_name"] = "mutated"

			actual, err := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))

			require.NoError(t, err)
			assert.Equal(t, "pid", actual.Query.Credentials[0].ID)
			assert.Equal(t, json.RawMessage(`{"session":"abc"}`), actual.Context)
			assert.Equal(t, "state-a", actual.DecryptionKey.KeyID)
			assert.Equal(t, "Erika", actual.Outcome.Presentations["pid"][0].Claims["given_name"])
		})
	}
}

func TestStore_JSONRoundTrip(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := newStore(new(vpTestNow))
			record := newVPTestTransaction(t, "a")
			record.Origin, record.Protocol, record.Flow = "https://rp.example", openid4vp.ProtocolSigned, openid4vp.FlowDCAPI

			require.NoError(t, store.CreateVPTransaction(ctx, record))

			actual, err := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))

			require.NoError(t, err)
			assert.JSONEq(t, vpJSON(t, record), vpJSON(t, actual))
			assert.Equal(t, "https://rp.example", actual.Origin)
			assert.Equal(t, "openid4vp-v1-signed", actual.Protocol)
			assert.Equal(t, openid4vp.Flow("dc_api"), actual.Flow)
			assert.Equal(t, json.Number("9007199254740993"), actual.Outcome.Presentations["pid"][0].Claims["serial"])
			assert.Equal(t, []any{json.Number("9007199254740993")}, actual.Query.Credentials[0].Claims[1].Values)
			assert.True(t, actual.DecryptionKey.Valid())
			assert.False(t, actual.DecryptionKey.IsPublic())
			assert.True(t, record.DecryptionKey.Key.(*ecdsa.PrivateKey).Equal(actual.DecryptionKey.Key))
			assert.Equal(t, record.ExpiresAt, actual.ExpiresAt)
			assert.Equal(t, record.Outcome.Presentations["pid"][0].Unrequested, actual.Outcome.Presentations["pid"][0].Unrequested)
		})
	}
}

func TestStore_SetVPTransactionRequested(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := newStore(new(vpTestNow))
			at := vpTestNow.Add(time.Second)

			require.NoError(t, store.CreateVPTransaction(ctx, newVPTestCreatedTransaction(t, "a")))

			err := store.SetVPTransactionRequested(ctx, openid4vp.Signature("id-a"), "qPmxiNFCR3QTm19POc8u", at)
			require.NoError(t, err)

			actual, errGet := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))
			errSecond := store.SetVPTransactionRequested(ctx, openid4vp.Signature("id-a"), "other", at)
			errUnknown := store.SetVPTransactionRequested(ctx, openid4vp.Signature("id-z"), "other", at)
			again, _ := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))

			require.NoError(t, errGet)
			assert.Equal(t, openid4vp.StatusRequested, actual.Status)
			assert.Equal(t, "qPmxiNFCR3QTm19POc8u", actual.WalletNonce)
			assert.Equal(t, at, actual.RequestedAt)
			assert.ErrorIs(t, errSecond, openid4vp.ErrTransactionState)
			assert.ErrorIs(t, errUnknown, openid4vp.ErrTransactionNotFound)
			assert.Equal(t, "qPmxiNFCR3QTm19POc8u", again.WalletNonce)
		})
	}
}

func TestStore_SetVPTransactionOutcome(t *testing.T) {
	testCases := []struct {
		name     string
		status   openid4vp.Status
		expected error
	}{
		{"ShouldStoreFromRequested", openid4vp.StatusRequested, nil},
		{"ShouldRejectFromCreated", openid4vp.StatusCreated, openid4vp.ErrTransactionState},
		{"ShouldRejectFromResponded", openid4vp.StatusResponded, openid4vp.ErrTransactionState},
	}

	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					store := newStore(new(vpTestNow))
					at := vpTestNow.Add(2 * time.Second)
					record := newVPTestCreatedTransaction(t, "a")
					record.Status = tc.status
					outcome := &openid4vp.Outcome{WalletError: &openid4vp.WalletError{Code: "access_denied", Description: "declined"}}

					require.NoError(t, store.CreateVPTransaction(ctx, record))

					err := store.SetVPTransactionOutcome(ctx, openid4vp.Signature("id-a"), outcome, openid4vp.Signature("code"), at)

					actual, errGet := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))

					require.NoError(t, errGet)

					if tc.expected != nil {
						assert.ErrorIs(t, err, tc.expected)
						assert.Equal(t, tc.status, actual.Status)
						assert.Nil(t, actual.Outcome)
						assert.Empty(t, actual.ResponseCodeSignature)
						assert.NotNil(t, actual.DecryptionKey)
					} else {
						assert.NoError(t, err)
						assert.Equal(t, openid4vp.StatusResponded, actual.Status)
						assert.Equal(t, outcome, actual.Outcome)
						assert.Equal(t, openid4vp.Signature("code"), actual.ResponseCodeSignature)
						assert.Equal(t, at, actual.RespondedAt)
						assert.Nil(t, actual.DecryptionKey)
					}
				})
			}
		})
	}
}

func TestStore_SetVPTransactionOutcome_Concurrent(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := newStore(new(vpTestNow))
			record := newVPTestCreatedTransaction(t, "a")
			record.Status = openid4vp.StatusRequested

			require.NoError(t, store.CreateVPTransaction(ctx, record))

			var (
				wg     sync.WaitGroup
				mu     sync.Mutex
				errs   = make([]error, 32)
				winner = -1
			)

			for i := range errs {
				wg.Go(func() {
					outcome := &openid4vp.Outcome{Rejected: string(rune('A' + i))}

					err := store.SetVPTransactionOutcome(ctx, openid4vp.Signature("id-a"), outcome, "", vpTestNow)

					mu.Lock()
					defer mu.Unlock()

					errs[i] = err

					if err == nil {
						winner = i
					}
				})
			}

			wg.Wait()

			var succeeded, refused int

			for _, err := range errs {
				switch {
				case err == nil:
					succeeded++
				case assert.ErrorIs(t, err, openid4vp.ErrTransactionState):
					refused++
				}
			}

			actual, err := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))

			require.NoError(t, err)
			require.GreaterOrEqual(t, winner, 0)
			assert.Equal(t, 1, succeeded)
			assert.Equal(t, 31, refused)
			assert.Equal(t, string(rune('A'+winner)), actual.Outcome.Rejected)
		})
	}
}

func TestStore_ConsumeVPTransaction(t *testing.T) {
	testCases := []struct {
		name      string
		status    openid4vp.Status
		stored    string
		given     string
		expected  error
		remaining bool
	}{
		{"ShouldConsumeWithTheCode", openid4vp.StatusResponded, openid4vp.Signature("code"), openid4vp.Signature("code"), nil, false},
		{"ShouldRejectWrongCode", openid4vp.StatusResponded, openid4vp.Signature("code"), openid4vp.Signature("other"), openid4vp.ErrResponseCode, true},
		{"ShouldRejectEmptyCode", openid4vp.StatusResponded, openid4vp.Signature("code"), "", openid4vp.ErrResponseCode, true},
		{"ShouldConsumeWithoutStoredCode", openid4vp.StatusResponded, "", "", nil, false},
		{"ShouldRejectRequested", openid4vp.StatusRequested, "", "", openid4vp.ErrTransactionState, true},
		{"ShouldRejectCreated", openid4vp.StatusCreated, "", "", openid4vp.ErrTransactionState, true},
	}

	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					store := newStore(new(vpTestNow))
					record := newVPTestCreatedTransaction(t, "a")
					record.Status, record.ResponseCodeSignature = tc.status, tc.stored

					require.NoError(t, store.CreateVPTransaction(ctx, record))

					consumed, err := store.ConsumeVPTransaction(ctx, openid4vp.Signature("id-a"), tc.given)

					_, errAfter := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))
					_, errSecond := store.ConsumeVPTransaction(ctx, openid4vp.Signature("id-a"), tc.given)

					if tc.expected != nil {
						assert.ErrorIs(t, err, tc.expected)
						assert.Nil(t, consumed)
						assert.NoError(t, errAfter)
						assert.ErrorIs(t, errSecond, tc.expected)
					} else {
						assert.NoError(t, err)
						assert.JSONEq(t, vpJSON(t, record), vpJSON(t, consumed))
						assert.ErrorIs(t, errAfter, openid4vp.ErrTransactionNotFound)
						assert.ErrorIs(t, errSecond, openid4vp.ErrTransactionNotFound)
					}
				})
			}
		})
	}
}

func TestStore_Expiry(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			now := vpTestNow
			store := newStore(&now)
			created := newVPTestCreatedTransaction(t, "a")
			responded := newVPTestCreatedTransaction(t, "b")
			responded.Status = openid4vp.StatusResponded
			deleted := newVPTestCreatedTransaction(t, "c")

			require.NoError(t, store.CreateVPTransaction(ctx, created))
			require.NoError(t, store.CreateVPTransaction(ctx, responded))
			require.NoError(t, store.CreateVPTransaction(ctx, deleted))

			now = created.ExpiresAt

			_, errGet := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))
			_, errHandle := store.GetVPTransactionByRequestHandle(ctx, "handle-a")
			_, errState := store.GetVPTransactionByState(ctx, "state-a")
			errRequested := store.SetVPTransactionRequested(ctx, openid4vp.Signature("id-a"), "nonce", now)
			errOutcome := store.SetVPTransactionOutcome(ctx, openid4vp.Signature("id-a"), &openid4vp.Outcome{}, "", now)
			_, errConsume := store.ConsumeVPTransaction(ctx, openid4vp.Signature("id-b"), "")
			errDelete := store.DeleteVPTransaction(ctx, openid4vp.Signature("id-c"))

			assert.ErrorIs(t, errGet, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errHandle, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errState, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errRequested, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errOutcome, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errConsume, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errConsume, oauth2.ErrNotFound)
			assert.ErrorIs(t, errDelete, openid4vp.ErrTransactionNotFound)
		})
	}
}

func TestStore_DeleteVPTransaction(t *testing.T) {
	for name, newStore := range vpStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store := newStore(new(vpTestNow))

			require.NoError(t, store.CreateVPTransaction(ctx, newVPTestTransaction(t, "a")))

			err := store.DeleteVPTransaction(ctx, openid4vp.Signature("id-a"))

			_, errGet := store.GetVPTransaction(ctx, openid4vp.Signature("id-a"))
			errSecond := store.DeleteVPTransaction(ctx, openid4vp.Signature("id-a"))
			errCreate := store.CreateVPTransaction(ctx, newVPTestTransaction(t, "a"))

			assert.NoError(t, err)
			assert.ErrorIs(t, errGet, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, errSecond, openid4vp.ErrTransactionNotFound)
			assert.NoError(t, errCreate)
		})
	}
}

func vpStores() map[string]func(now *time.Time) openid4vp.Storage {
	return map[string]func(now *time.Time) openid4vp.Storage{
		"MemoryStore": func(now *time.Time) openid4vp.Storage {
			store := storage.NewMemoryStore()
			store.Clock = func() time.Time { return *now }

			return store
		},
		"ZeroValueMemoryStore": func(now *time.Time) openid4vp.Storage {
			return &storage.MemoryStore{Clock: func() time.Time { return *now }}
		},
		"HydratingMemoryStore": func(now *time.Time) openid4vp.Storage {
			store := storage.NewHydratingMemoryStore()
			store.Clock = func() time.Time { return *now }

			return store
		},
	}
}

func vpJSON(t *testing.T, record *openid4vp.Transaction) string {
	t.Helper()

	data, err := json.Marshal(record)
	require.NoError(t, err)

	return string(data)
}

func newVPTestCreatedTransaction(t *testing.T, suffix string) *openid4vp.Transaction {
	t.Helper()

	record := newVPTestTransaction(t, suffix)
	record.Status = openid4vp.StatusCreated
	record.WalletNonce = ""
	record.Outcome = nil
	record.ResponseCodeSignature = ""
	record.RequestedAt, record.RespondedAt = time.Time{}, time.Time{}

	return record
}

func newVPTestTransaction(t *testing.T, suffix string) *openid4vp.Transaction {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	required := true

	return &openid4vp.Transaction{
		IDSignature:   openid4vp.Signature("id-" + suffix),
		RequestHandle: "handle-" + suffix,
		State:         "state-" + suffix,
		Nonce:         "nonce-" + suffix,
		WalletNonce:   "wallet-nonce-" + suffix,
		ClientID:      "x509_hash:abc",
		Flow:          openid4vp.FlowSameDevice,
		ResponseMode:  openid4vp.ResponseModeDirectPostJWT,
		RedirectURI:   "https://rp.example/cb",
		Query: &dcql.Query{
			Credentials: []dcql.CredentialQuery{
				{
					ID:     "pid",
					Format: dcql.FormatSDJWTVC,
					Meta:   map[string]any{"vct_values": []any{"urn:eudi:pid:1"}},
					Claims: []dcql.ClaimsQuery{
						{ID: "name", Path: claimspath.Pointer{claimspath.Key("given_name")}},
						{ID: "serial", Path: claimspath.Pointer{claimspath.Key("serial")}, Values: []any{json.Number("9007199254740993")}},
					},
				},
			},
			CredentialSets: []dcql.CredentialSetQuery{{Options: [][]string{{"pid"}}, Required: &required}},
		},
		DecryptionKey: &jose.JSONWebKey{Key: key, KeyID: "state-" + suffix, Algorithm: "ECDH-ES", Use: "enc"},
		Status:        openid4vp.StatusRequested,
		Outcome: &openid4vp.Outcome{
			Presentations: map[string][]*openid4vp.Presentation{
				"pid": {
					{
						QueryID:            "pid",
						Format:             dcql.FormatSDJWTVC,
						Type:               "urn:eudi:pid:1",
						AlsoKnownAs:        []string{"urn:eudi:pid"},
						Claims:             map[string]any{"given_name": "Erika", "serial": json.Number("9007199254740993"), "address": map[string]any{"locality": "Berlin"}},
						Status:             map[string]any{"status_list": map[string]any{"idx": json.Number("7"), "uri": "https://issuer.example/status"}},
						IssuerMechanism:    "x5c",
						IssuerCertificates: [][]byte{{0x30, 0x01}},
						ClaimedIssuer:      "https://issuer.example",
						HolderKey:          &jose.JSONWebKey{Key: &holder.PublicKey, Algorithm: "ES256"},
						HolderBound:        true,
						Match:              &dcql.Match{ClaimSet: -1, ClaimIDs: []string{"name", "serial"}},
						Unrequested:        []claimspath.Pointer{{claimspath.Key("address"), claimspath.Key("locality")}},
					},
				},
			},
			Discarded: []*openid4vp.Discarded{{QueryID: "pid", Index: 1, Reason: "untrusted issuer"}},
		},
		ResponseCodeSignature: openid4vp.Signature("code-" + suffix),
		Context:               json.RawMessage(`{"session":"abc"}`),
		CreatedAt:             vpTestNow,
		RequestedAt:           vpTestNow.Add(time.Second),
		RespondedAt:           vpTestNow.Add(2 * time.Second),
		ExpiresAt:             vpTestNow.Add(5 * time.Minute),
	}
}
