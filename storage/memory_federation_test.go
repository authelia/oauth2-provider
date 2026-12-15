// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
)

func TestMemoryStoreOpenIDFederationRegistration(t *testing.T) {
	const id = "https://rp.example.com"

	stores := map[string]func() oauth2.OpenIDFederationStorage{
		"MemoryStore":          func() oauth2.OpenIDFederationStorage { return NewMemoryStore() },
		"HydratingMemoryStore": func() oauth2.OpenIDFederationStorage { return NewHydratingMemoryStore() },
		"ZeroValue":            func() oauth2.OpenIDFederationStorage { return &MemoryStore{} },
	}

	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldReturnAnEqualAndDistinctRegistration", func(t *testing.T) {
				store, registration := newStore(), testFederationRegistration(id, "example.com", time.Hour)

				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), registration))

				registration.TrustChain[0] = "changed"
				registration.Metadata.ClientName = "changed"

				for range 2 {
					stored, err := store.GetOpenIDFederationRegistration(t.Context(), id)
					require.NoError(t, err)

					assert.NotZero(t, stored.Version)

					stored.Version = 0

					assert.Equal(t, testFederationRegistration(id, "example.com", time.Hour), stored)

					stored.TrustChain[0] = "changed"
					stored.Metadata.RedirectURIs[0] = "changed"
				}
			})

			t.Run("ShouldNotFindAnAbsentRegistration", func(t *testing.T) {
				store := newStore()

				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), testFederationRegistration(id, "example.com", time.Hour)))

				for _, absent := range []string{"", id + "/", "https://other.example.com"} {
					stored, err := store.GetOpenIDFederationRegistration(t.Context(), absent)

					assert.Nil(t, stored)
					assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrNotFound))
				}
			})

			t.Run("ShouldReplace", func(t *testing.T) {
				store, replacement := newStore(), testFederationRegistration(id, "example.org", 2*time.Hour)

				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), testFederationRegistration(id, "example.com", time.Hour)))

				first, err := store.GetOpenIDFederationRegistration(t.Context(), id)
				require.NoError(t, err)

				replacement.Version = first.Version

				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), replacement))
				assert.Equal(t, first.Version, replacement.Version)

				stored, err := store.GetOpenIDFederationRegistration(t.Context(), id)
				require.NoError(t, err)

				assert.NotEqual(t, first.Version, stored.Version)

				stored.Version = first.Version

				assert.Equal(t, replacement, stored)
				assert.Equal(t, 0, testFederationCount(t, store, "example.com"))
				assert.Equal(t, 1, testFederationCount(t, store, "example.org"))
			})

			t.Run("ShouldRefuseAnotherVersion", func(t *testing.T) {
				store := newStore()

				refuse := func(version uint64) {
					t.Helper()

					before, _ := store.GetOpenIDFederationRegistration(t.Context(), id)

					registration := testFederationRegistration(id, "example.org", time.Hour)
					registration.Version = version

					require.ErrorIs(t, store.SetOpenIDFederationRegistration(t.Context(), registration), oauth2.ErrSerializationFailure)

					after, _ := store.GetOpenIDFederationRegistration(t.Context(), id)

					assert.Equal(t, before, after)
				}

				refuse(1)

				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), testFederationRegistration(id, "example.com", time.Hour)))

				first, err := store.GetOpenIDFederationRegistration(t.Context(), id)
				require.NoError(t, err)

				refuse(0)
				refuse(first.Version + 1)

				// A registration which is made again does not have the version of the one which was removed.
				require.NoError(t, store.DeleteOpenIDFederationRegistration(t.Context(), id))
				refuse(first.Version)
				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), testFederationRegistration(id, "example.com", time.Hour)))
				refuse(first.Version)
			})

			t.Run("ShouldDelete", func(t *testing.T) {
				store := newStore()

				require.NoError(t, store.DeleteOpenIDFederationRegistration(t.Context(), id))
				require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), testFederationRegistration(id, "example.com", time.Hour)))
				require.NoError(t, store.DeleteOpenIDFederationRegistration(t.Context(), id))

				_, err := store.GetOpenIDFederationRegistration(t.Context(), id)

				assert.ErrorIs(t, err, oauth2.ErrNotFound)
			})

			t.Run("ShouldDeleteOnlyWhatExpiredBeforeTheTime", func(t *testing.T) {
				store := newStore()

				require.NoError(t, store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), testFederationTime))

				for i, lifespan := range []time.Duration{-time.Second, 0, time.Second} {
					require.NoError(t, store.SetOpenIDFederationRegistration(t.Context(), testFederationRegistration(fmt.Sprintf("https://rp%d.example.com", i), "example.com", lifespan)))
				}

				assert.Equal(t, 3, testFederationCount(t, store, "example.com"))

				require.NoError(t, store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), testFederationTime))

				assert.Equal(t, 2, testFederationCount(t, store, "example.com"))

				_, err := store.GetOpenIDFederationRegistration(t.Context(), "https://rp0.example.com")

				assert.ErrorIs(t, err, oauth2.ErrNotFound)
			})

			t.Run("ShouldRefuseNil", func(t *testing.T) {
				assert.EqualError(t, newStore().SetOpenIDFederationRegistration(t.Context(), nil), "the OpenID Federation registration is nil")
			})

			t.Run("ShouldServeParallelCalls", func(t *testing.T) {
				store := newStore()

				var wg sync.WaitGroup

				for i := range 8 {
					wg.Go(func() {
						current, written := fmt.Sprintf("https://rp%d.example.com", i%2), 0

						for written < 50 {
							registration := testFederationRegistration(current, "example.com", time.Hour)

							if stored, err := store.GetOpenIDFederationRegistration(t.Context(), current); err == nil {
								registration = stored
							}

							registration.IssuedAt = registration.IssuedAt.Add(time.Second)

							if err := store.SetOpenIDFederationRegistration(t.Context(), registration); err == nil {
								written++
							} else {
								assert.ErrorIs(t, err, oauth2.ErrSerializationFailure)
							}

							assert.NoError(t, store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), testFederationTime))
						}
					})
				}

				wg.Wait()

				assert.Equal(t, 2, testFederationCount(t, store, "example.com"))

				// No write is lost.
				for _, current := range []string{"https://rp0.example.com", "https://rp1.example.com"} {
					stored, err := store.GetOpenIDFederationRegistration(t.Context(), current)
					require.NoError(t, err)

					assert.Equal(t, testFederationRegistration(current, "example.com", time.Hour).IssuedAt.Add(200*time.Second), stored.IssuedAt)
				}
			})
		})
	}
}

var testFederationTime = time.Date(2026, time.December, 13, 12, 0, 0, 0, time.UTC)

var testFederationKey = func() (key jose.JSONWebKey) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: testFederationTime, NotAfter: testFederationTime.Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		panic(err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}

	thumbprint, sum := sha1.Sum(der), sha256.Sum256(der)

	return jose.JSONWebKey{Key: private.Public(), KeyID: "rp", Algorithm: "ES256", Use: "sig", Certificates: []*x509.Certificate{certificate}, CertificateThumbprintSHA1: thumbprint[:], CertificateThumbprintSHA256: sum[:]}
}()

func testFederationRegistration(id, domain string, lifespan time.Duration) (registration *oauth2.OpenIDFederationRegistration) {
	return &oauth2.OpenIDFederationRegistration{
		ID:               id,
		RegistrationType: oauth2.OpenIDFederationRegistrationTypeAutomatic,
		TrustAnchor:      "https://ta.example.net",
		TrustChain:       []string{"leaf", "subordinate", "anchor"},
		Metadata: &oauth2.ClientRegistrationMetadata{
			ClientName:   "RP",
			RedirectURIs: []string{id + "/callback"},
			JSONWebKeys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testFederationKey}},
			Extra:        map[string]any{"organization_name": "Example", "contacts_of": map[string]any{"values": []any{"a", "b"}}},
		},
		Domain:       domain,
		IssuedAt:     testFederationTime.Add(-time.Minute),
		RegisteredAt: testFederationTime,
		ExpiresAt:    testFederationTime.Add(lifespan),
	}
}

func testFederationCount(t *testing.T, store oauth2.OpenIDFederationStorage, domain string) (count int) {
	t.Helper()

	count, err := store.CountOpenIDFederationRegistrations(t.Context(), domain)
	require.NoError(t, err)

	return count
}
