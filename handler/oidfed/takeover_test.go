// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/cimd"
	"authelia.com/provider/oauth2/storage"
)

const (
	testHostLeaf     = "leaf.example"
	testHostDocument = "client.example"

	testLeaf     = "https://" + testHostLeaf
	testAttacker = "https://attacker.example/callback"

	testDocument         = "https://" + testHostDocument + "/client"
	testDocumentCallback = "https://" + testHostDocument + "/callback"
)

var testLocations = []struct {
	name  string
	serve http.HandlerFunc
	final bool
	valid bool
}{
	{"WhichPublishesNothing", http.NotFound, true, true},
	{"WhichRefuses", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusForbidden) }, false, true},
	{"WhichDoesNotAnswer", testAbort, false, true},
	{"WhichAnswersWithAnotherMediaType", func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("<html></html>")) }, true, true},
	{"WhichAnswersWithGarbage", func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }, true, false},
}

// documentConfigs are configurations of Client ID Metadata Documents, and whether they apply to testDocument.
var documentConfigs = []struct {
	name    string
	mutate  func(e *testEnv)
	applies bool
}{
	{"WithoutAResolver", func(e *testEnv) { e.provider.ClientIDMetadataDocumentResolver = nil }, false},
	{"ForAnotherDomain", func(e *testEnv) {
		e.provider.ClientIDMetadataDocumentAllowedDomainSuffixes = []string{"other.example"}
	}, false},
	{"ForTheDomain", func(e *testEnv) {
		e.provider.ClientIDMetadataDocumentAllowedDomainSuffixes = []string{testHostDocument}
	}, true},
	{"WhenItIsNotKnown", func(e *testEnv) { e.resolver.config.RegistrationTypes = testTypes{} }, true},
}

// newTakeoverEnv publishes the RP with the time of now, and returns a later Trust Chain of the attacker for it.
func newTakeoverEnv(t *testing.T, mutate ...func(e *testEnv)) (e *testEnv, chain []string) {
	t.Helper()

	e = newTestEnv(t, mutate...)

	published := e.rp.Configuration()

	e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))
	e.f.SetNow(e.f.Now().Add(time.Second))

	return e, e.rogue(t, testRP).Chain(testA)
}

func requireRegistrationUnchanged(t *testing.T, e *testEnv, client oauth2.Client, err error) {
	t.Helper()

	require.NoError(t, err)
	assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
	assert.Equal(t, "rp", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)

	client, err = e.resolve(t)
	require.NoError(t, err)
	assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
}

// TestResolveTrustChainOfAnotherPartyForARegistration sends Trust Chains which another party made for an entity which
// is registered, one after another.
func TestResolveTrustChainOfAnotherPartyForARegistration(t *testing.T) {
	// Each request has another forged Entity Configuration, which is later than the stored one.
	t.Run("ShouldKeepARegistrationAfterOneRequestWhenNothingLaterIsPublished", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e, _ := newTakeoverEnv(t)

			_, err := e.resolve(t)
			require.NoError(t, err)

			errs := &testErrors{}

			e.config.RequireTrustChain, e.config.OnError = required, errs.add
			e.renew(t)

			first := e.record(t, testRP)

			for range 3 {
				e.f.SetNow(e.f.Now().Add(time.Second))

				chain := e.rogue(t, testRP).Chain(testA)

				entity, superiors := e.f.Requests(testHostRP), e.f.Requests("")-e.f.Requests(testHostRP)

				client, err := e.resolveWith(t, chain)
				requireRegistrationUnchanged(t, e, client, err)

				assert.Equal(t, entity+1, e.f.Requests(testHostRP))
				assert.Equal(t, superiors, e.f.Requests("")-e.f.Requests(testHostRP))
				assert.Equal(t, first, e.record(t, testRP))

				errs.require(t, "was not replaced by one from the 'trust_chain'")
			}
		}
	})

	// The entity publishes a later Entity Configuration itself, which is used in place of the forged one.
	t.Run("ShouldUseALaterPublishedConfigurationInPlaceOfAnotherParty", func(t *testing.T) {
		e, _ := newTakeoverEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))
		e.setMetadata(map[string]any{"redirect_uris": []string{testRP + "/next"}})

		published := e.rp.Configuration()

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))
		e.f.SetNow(e.f.Now().Add(time.Second))

		client, err := e.resolveWith(t, e.rogue(t, testRP).Chain(testA))
		require.NoError(t, err)
		assert.Equal(t, []string{testRP + "/next"}, client.GetRedirectURIs())
		assert.Equal(t, []string{testRP + "/next"}, e.record(t, testRP).Metadata.RedirectURIs)
	})

	// The entity signs with a key which its location does not have yet, and names another Trust Anchor.
	t.Run("ShouldUseThePublishedConfigurationForAnotherTrustAnchor", func(t *testing.T) {
		e, _ := newTakeoverEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)
		require.Equal(t, testA, e.record(t, testRP).TrustAnchor)

		e.rp.AddKey()
		e.rp.SignWithNewKey()

		client, err := e.resolveWith(t, e.rp.Chain(testB))
		require.NoError(t, err)
		assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
	})
}

// TestResolveTrustChainOfAnotherParty sends a Trust Chain which a leaf of the Trust Anchor A made for an identifier it
// does not control.
func TestResolveTrustChainOfAnotherParty(t *testing.T) {
	setup, requireUnchanged := newTakeoverEnv, requireRegistrationUnchanged

	t.Run("ShouldNotReplaceARegistration", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e, chain := setup(t)

			_, err := e.resolve(t)
			require.NoError(t, err)

			e.config.RequireTrustChain = required
			e.renew(t)

			client, err := e.resolveWith(t, chain)
			requireUnchanged(t, e, client, err)

			// It is tried once.
			requests := e.f.Requests("")

			for range 3 {
				_, err = e.resolveWith(t, chain)
				require.NoError(t, err)
			}

			assert.Equal(t, requests, e.f.Requests(""))
		}
	})

	t.Run("ShouldNotReplaceARegistrationOfAnEntity", func(t *testing.T) {
		for _, location := range testLocations {
			for _, required := range []bool{false, true} {
				t.Run(location.name, func(t *testing.T) {
					e, chain := setup(t)

					_, err := e.resolve(t)
					require.NoError(t, err)

					e.config.RequireTrustChain = required
					e.renew(t)
					e.f.Handle(testHostRP, location.serve)

					before := e.f.Requests("")

					client, err := e.resolveWith(t, chain)
					requireUnchanged(t, e, client, err)
					assert.Equal(t, before+1, e.f.Requests(""))
				})
			}
		}
	})

	t.Run("ShouldRegisterThePublishedConfigurationFirst", func(t *testing.T) {
		e, chain := setup(t)

		client, err := e.resolveWith(t, chain)
		requireUnchanged(t, e, client, err)
	})

	t.Run("ShouldRefuseAnUnknownEntityWhenATrustChainIsRequired", func(t *testing.T) {
		e, chain := setup(t, func(e *testEnv) { e.config.RequireTrustChain = true })

		_, err := e.resolveWith(t, chain)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Nil(t, e.record(t, testRP))
		assert.Equal(t, 1, e.f.Requests(""))
	})

	t.Run("ShouldRefuseAnEntityOutsideTheFederation", func(t *testing.T) {
		e, _ := setup(t)

		e.f.AddEntity(testStranger)

		_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), e.rogue(t, testStranger).Chain(testA), nil), testStranger)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Nil(t, e.record(t, testStranger))
	})

	// The Entity Configuration is the one which the RP publishes, and the statement about the Intermediate Entity which
	// is its superior is one of the leaf.
	t.Run("ShouldNotUseAStatementAboutTheSuperior", func(t *testing.T) {
		for _, tc := range []struct{ required, absent bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
			e, _ := setup(t, func(e *testEnv) { e.config.RequireTrustChain = tc.required })

			if tc.absent {
				e.f.Fail(testHostIM, http.StatusNotFound)
			}

			g := e.foreign(t)

			im := g.AddEntity(testIM, testLeaf)
			im.RotateKey()
			im.SetPolicyFor(testRP, redirectPolicy(testAttacker))

			rp := g.AddEntity(testRP, testIM)

			chain := append([]string{e.rp.Configuration()}, rp.Chain(testA)[1:]...)

			_, err := e.config.Chains.ValidateTrustChain(chain)
			require.NoError(t, err)

			client, err := e.resolveWith(t, chain)

			if tc.required {
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)
				assert.Nil(t, e.record(t, testRP))
				assert.Equal(t, 2, e.f.Requests(""))

				continue
			}

			requireUnchanged(t, e, client, err)
		}
	})

	// The Entity Configuration is the one which the RP publishes, and the statement about the RP is one of the leaf,
	// which the RP does not name in its 'authority_hints'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	t.Run("ShouldNotUseAStatementOfAMemberAboutAnEntityWhichPublishes", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			for _, stored := range []string{"Nothing", "AnExpiredRegistration", "APrunedRegistration"} {
				t.Run(fmt.Sprintf("ShouldNotUseItWith%sAndRequired%t", stored, required), func(t *testing.T) {
					e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

					published := e.rp.Configuration()

					e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))

					if stored != "Nothing" {
						_, err := e.resolveWith(t, e.rp.Chain(testA))
						require.NoError(t, err)

						e.f.SetNow(e.f.Now().Add(25 * time.Hour))

						if stored == "APrunedRegistration" {
							e.f.SetNow(e.f.Now().Add(24 * time.Hour))

							require.NoError(t, e.store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), e.f.Now().Add(-24*time.Hour)))
							require.Nil(t, e.record(t, testRP))
						}

						published = e.rp.Configuration()

						e.renew(t)
					}

					g := e.foreign(t)
					g.Entity(testLeaf).SetPolicyFor(testRP, redirectPolicy(testAttacker))
					g.AddEntity(testRP, testLeaf)

					chain := []string{published, g.Entity(testLeaf).SubordinateStatement(testRP), g.Entity(testA).SubordinateStatement(testLeaf)}

					_, err := e.config.Chains.ValidateTrustChain(chain)
					assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)
					assert.ErrorContains(t, err, "authority_hints")

					client, err := e.resolveWith(t, chain)

					if required {
						requireRefused(t, err, oauth2.ErrInvalidTrustChain)

						if record := e.record(t, testRP); record != nil {
							assert.Equal(t, []string{testCallback}, record.Metadata.RedirectURIs)
							assert.False(t, e.f.Now().Before(record.ExpiresAt))
						}

						return
					}

					requireUnchanged(t, e, client, err)
					assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)
				})
			}
		}
	})

	// The Intermediate Entity signed its statement, and the one about it is of a superior it does not have.
	t.Run("ShouldNotUseAStatementOfAnotherSuperiorOfTheSuperior", func(t *testing.T) {
		e, _ := setup(t, func(e *testEnv) { e.config.RequireTrustChain = true })

		g := e.foreign(t)
		g.Entity(testLeaf).SetPolicyFor(testIM, redirectPolicy(testAttacker))
		g.AddEntity(testIM, testLeaf)

		chain := append([]string{e.rp.Configuration()}, g.AddEntity(testRP, testIM).Chain(testA)[1:]...)

		_, err := e.resolveWith(t, chain)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Nil(t, e.record(t, testRP))
	})
}

// TestResolveTrustChainOfAnotherPartyWithoutConfirmation sends a Trust Chain which a leaf of the Trust Anchor A made
// for an identifier whose own location does not confirm it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func TestResolveTrustChainOfAnotherPartyWithoutConfirmation(t *testing.T) {
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	t.Run("ShouldNotRegisterAnEntityWhichDoesNotConfirm", func(t *testing.T) {
		for _, location := range testLocations {
			for _, required := range []bool{false, true} {
				t.Run(location.name, func(t *testing.T) {
					e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

					e.f.Handle(testHostRP, location.serve)

					_, err := e.resolveWith(t, e.rogue(t, testRP).Chain(testA))

					if location.final {
						requireRefused(t, err, oauth2.ErrInvalidTrustChain)
					} else {
						requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
					}

					assert.Nil(t, e.record(t, testRP))
					assert.Equal(t, 1, e.f.Requests(""))
				})
			}
		}
	})

	// Neither a name below a permitted domain nor one at the host of an entity has an Entity Configuration.
	t.Run("ShouldNotRegisterAMadeUpName", func(t *testing.T) {
		for _, id := range []string{"https://app." + testHostRP, testRP + "/%2e", testRP + "/app"} {
			for _, required := range []bool{false, true} {
				e := newTestEnv(t, func(e *testEnv) {
					e.config.RequireTrustChain, e.config.AllowedDomainSuffixes = required, []string{testHostRP}
				})

				require.True(t, oauth2.IsOpenIDFederationEntityIdentifier(id))

				chain := e.rogue(t, id).Chain(testA)

				_, err := e.config.Chains.ValidateTrustChain(chain)
				require.NoError(t, err)

				_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), id)
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).DebugField, "it publishes no Entity Configuration")
				assert.Nil(t, e.record(t, id))
			}
		}
	})

	// The registration expired, and the entity does not answer.
	t.Run("ShouldNotReplaceAnExpiredRegistrationWhileTheEntityDoesNotAnswer", func(t *testing.T) {
		for _, location := range testLocations {
			for _, required := range []bool{false, true} {
				t.Run(location.name, func(t *testing.T) {
					e := newTestEnv(t)
					e.rp.SetLifetime(time.Minute)

					_, err := e.resolve(t)
					require.NoError(t, err)

					e.config.RequireTrustChain = required
					e.renew(t)

					e.f.SetNow(e.f.Now().Add(time.Hour))
					e.f.Handle(testHostRP, location.serve)

					_, err = e.resolveWith(t, e.rogue(t, testRP).Chain(testA))

					if location.final {
						requireRefused(t, err, oauth2.ErrInvalidTrustChain)
					} else {
						requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
					}

					assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)

					e.f.Handle(testHostRP, nil)
					e.f.SetNow(e.f.Now().Add(refusalLifespan))

					client, err := e.resolveWith(t, e.rp.Chain(testA))
					require.NoError(t, err)
					assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
					assert.Equal(t, "rp", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)
				})
			}
		}
	})

	// A domain has no place left when it has 100 registrations.
	t.Run("ShouldNotFillTheDomainOfAnEntityWithMadeUpNames", func(t *testing.T) {
		e, _ := newTakeoverEnv(t)

		for i := range DefaultMaxRegistrationsPerDomain {
			id := fmt.Sprintf("https://n%d.%s", i, testHostRP)

			_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), e.rogue(t, id).Chain(testA), nil), id)
			requireRefused(t, err, oauth2.ErrInvalidTrustChain)

			e.f.SetNow(e.f.Now().Add(time.Second))
		}

		count, err := e.store.CountOpenIDFederationRegistrations(t.Context(), testHostRP)
		require.NoError(t, err)
		assert.Zero(t, count)

		client, err := e.resolve(t)
		requireRegistrationUnchanged(t, e, client, err)
	})
}

// TestResolveTrustChainOfARegisteredEntityWithoutConfirmation sends the Trust Chain which the entity made, while its
// own location does not confirm it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
func TestResolveTrustChainOfARegisteredEntityWithoutConfirmation(t *testing.T) {
	// The registration ended, and a key of its Entity Configuration signed the later one.
	t.Run("ShouldRenewWithTheKeyOfTheRegistrationWhileTheEntityDoesNotAnswer", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			serve   http.HandlerFunc
			renewed bool
		}{
			{"WhichRefuses", testLocations[1].serve, true},
			{"WhichDoesNotAnswer", testLocations[2].serve, true},
			{"WhichPublishesNothing", http.NotFound, false},
		} {
			for _, required := range []bool{false, true} {
				t.Run(tc.name, func(t *testing.T) {
					e := newTestEnv(t, func(e *testEnv) {
						e.config.RequireTrustChain, e.config.MaxLifespan = required, time.Minute
					})

					_, err := e.resolveWith(t, e.rp.Chain(testA))
					require.NoError(t, err)

					e.f.SetNow(e.f.Now().Add(2 * time.Minute))
					e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

					chain := e.rp.Chain(testA)

					e.f.Handle(testHostRP, tc.serve)

					client, err := e.resolveWith(t, chain)

					if !tc.renewed {
						requireRefused(t, err, oauth2.ErrInvalidTrustChain)
						assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)

						return
					}

					require.NoError(t, err)
					assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
					assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
				})
			}
		}
	})
}

// TestResolveTrustChainOfAnEntity sends the Trust Chain which the entity or its superior made.
func TestResolveTrustChainOfAnEntity(t *testing.T) {
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	t.Run("ShouldNotRegisterAnEntityFromItsTrustChainAlone", func(t *testing.T) {
		for _, location := range testLocations {
			for _, required := range []bool{false, true} {
				t.Run(location.name, func(t *testing.T) {
					e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

					e.f.Handle(testHostRP, location.serve)

					chain := e.rp.Chain(testB)

					_, err := e.resolveWith(t, chain)

					assert.Equal(t, 1, e.f.Requests(""))
					assert.Nil(t, e.record(t, testRP))

					if location.final {
						requireRefused(t, err, oauth2.ErrInvalidTrustChain)
					} else {
						requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
					}

					e.f.Handle(testHostRP, nil)
					e.f.SetNow(e.f.Now().Add(refusalLifespan))

					_, err = e.resolveWith(t, chain)
					require.NoError(t, err)
					assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
				})
			}
		}
	})

	// The registration ended because its Entity Configuration did.
	t.Run("ShouldKnowTheKeyOfARegistrationWhoseStatementExpired", func(t *testing.T) {
		for _, known := range []bool{true, false} {
			e := newTestEnv(t)
			e.rp.SetLifetime(time.Minute)

			_, err := e.resolve(t)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(time.Hour))

			if !known {
				e.rp.RotateKey()
			}

			chain := e.rp.Chain(testA)

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }))

			_, err = e.resolveWith(t, chain)

			if known {
				require.NoError(t, err)
			} else {
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)
			}
		}
	})

	for _, tc := range endedKeys {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			tc.before(t, e)

			_, err := e.resolve(t)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(tc.after))
			e.rp.SetClaim("jwks", nil)

			chain := e.rp.Chain(testA)

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }))

			_, err = e.resolveWith(t, chain)

			if tc.known {
				require.NoError(t, err)
			} else {
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)
			}
		})
	}

	// A request to each Intermediate Entity follows the one to the entity.
	t.Run("ShouldConfirmTheIntermediateEntities", func(t *testing.T) {
		for anchor, requests := range map[string]int{testA: 1, testB: 2} {
			for _, required := range []bool{false, true} {
				e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

				_, err := e.resolveWith(t, e.rp.Chain(anchor))
				require.NoError(t, err)
				assert.Equal(t, anchor, e.record(t, testRP).TrustAnchor)
				assert.Equal(t, requests, e.f.Requests(""))
			}
		}
	})

	t.Run("ShouldNotUseTheTrustChainWhenAnIntermediateEntityDoesNotAnswer", func(t *testing.T) {
		e := newTestEnv(t)

		e.f.Fail(testHostIM, http.StatusServiceUnavailable)

		_, err := e.resolveWith(t, e.rp.Chain(testB))
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldNotUseAStatementWithAKeyWhichTheIntermediateEntityReplaced", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = true })

		old := e.rp.Chain(testB)

		e.im.RotateKey()

		_, err := e.resolveWith(t, old)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		_, err = e.resolveWith(t, e.rp.Chain(testB))
		require.NoError(t, err)
	})

	t.Run("ShouldNotUseTheTrustChainWhenThePublishedConfigurationIsNotSigned", func(t *testing.T) {
		e := newTestEnv(t)

		published := e.rp.Configuration()
		published = published[:len(published)-8] + "AAAAAAAA"

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))

		_, err := e.resolveWith(t, e.rp.Chain(testA))
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Equal(t, 1, e.f.Requests(""))
	})

	t.Run("ShouldUseThePublishedConfigurationInPlaceOfAnOlderOne", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

			old := e.rp.Chain(testA)

			e.f.SetNow(e.f.Now().Add(time.Minute))
			e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

			client, err := e.resolveWith(t, old)
			require.NoError(t, err)
			assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
			assert.Equal(t, 1, e.f.Requests(""))
		}
	})

	// See: https://openid.net/specs/openid-federation-1_0.html#section-11.2
	t.Run("ShouldFollowAKeyRollover", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

			for _, step := range []func(){func() {}, e.rp.AddKey, e.rp.SignWithNewKey, e.rp.RemoveOldKeys} {
				step()

				e.f.SetNow(e.f.Now().Add(time.Minute))

				_, err := e.resolveWith(t, e.rp.Chain(testA))
				require.NoError(t, err)
				assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
			}
		}
	})

	// The Trust Chain is signed with the old key, which the superiors still know, and the new one is published.
	t.Run("ShouldUseTheTrustChainWhenNoSuperiorKnowsThePublishedKey", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTestEnv(t, func(e *testEnv) { e.config.RequireTrustChain = required })

			e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

			chain := e.rp.Chain(testA)

			e.f.SetNow(e.f.Now().Add(time.Second))
			e.rp.AddKey()
			e.rp.SignWithNewKey()
			e.setMetadata(nil)

			published, statement := e.rp.Configuration(), e.a.SubordinateStatement(testRP)

			require.NotEmpty(t, statement)

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))
			e.f.Handle(testHostA, testSuperior(e.a.Configuration(), chain[1]))
			e.f.Fail(testHostIM, http.StatusNotFound)

			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
		}
	})

	// The new key is in the Trust Chain before it is published: the entity is registered when it is published.
	t.Run("ShouldNotUseAKeyWhichIsNotPublished", func(t *testing.T) {
		e := newTestEnv(t)

		published := e.rp.Configuration()

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))
		e.rp.RotateKey()

		_, err := e.resolveWith(t, e.rp.Chain(testA))
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		published = e.rp.Configuration()

		e.f.SetNow(e.f.Now().Add(refusalLifespan))

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
	})
}

// TestResolveTrustChainOfADocumentClient sends Trust Chains for the identifier of a Client ID Metadata Document.
func TestResolveTrustChainOfADocumentClient(t *testing.T) {
	setup := func(t *testing.T, location http.HandlerFunc, mutate ...func(e *testEnv)) (e *testEnv) {
		t.Helper()

		e = newTestEnv(t, mutate...)
		e.documents(t, location)

		return e
	}

	get := func(ctx context.Context, e *testEnv) (client oauth2.Client, err error) {
		return oauth2.GetClient(ctx, e.provider, e.store, testDocument)
	}

	requireDocument := func(t *testing.T, e *testEnv) {
		t.Helper()

		client, err := get(t.Context(), e)
		require.NoError(t, err)
		assert.IsType(t, &cimd.Client{}, client)
		assert.Equal(t, []string{testDocumentCallback}, client.GetRedirectURIs())
		assert.Nil(t, e.record(t, testDocument))
	}

	t.Run("ShouldNotReplaceOrLockOutTheDocument", func(t *testing.T) {
		for _, location := range testLocations {
			for _, seen := range []bool{false, true} {
				for _, required := range []bool{false, true} {
					t.Run(location.name, func(t *testing.T) {
						e := setup(t, location.serve, func(e *testEnv) { e.config.RequireTrustChain = required })

						if seen && location.valid {
							requireDocument(t, e)
						}

						before := e.f.Requests(testHostDocument)

						_, err := get(oauth2.WithOpenIDFederationTrustChain(t.Context(), e.rogue(t, testDocument).Chain(testA), nil), e)

						assert.Equal(t, before+1, e.f.Requests(testHostDocument))
						assert.Nil(t, e.record(t, testDocument))

						if !location.valid {
							require.ErrorIs(t, err, oauth2.ErrInvalidTrustChain)

							return
						}

						if location.final {
							requireRefused(t, err, oauth2.ErrInvalidTrustChain)
						} else {
							requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
						}

						assert.False(t, e.resolver.isEntity(t.Context(), testDocument))
						requireDocument(t, e)

						e.f.SetNow(e.f.Now().Add(23 * time.Hour))
						requireDocument(t, e)
					})
				}
			}
		}
	})

	t.Run("ShouldRegisterAnEntityWhichPublishes", func(t *testing.T) {
		e := setup(t, nil)

		rp := e.f.AddEntity(testDocument, testA)
		rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		published := rp.Configuration()

		e.documents(t, func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) })

		client, err := get(oauth2.WithOpenIDFederationTrustChain(t.Context(), rp.Chain(testA), nil), e)
		require.NoError(t, err)
		assert.IsType(t, &Client{}, client)
		assert.Equal(t, 1, e.f.Requests(""))

		e.f.SetNow(e.f.Now().Add(time.Second))

		// What was confirmed stays when the location is empty, for the entity too.
		e.documents(t, http.NotFound)

		for _, chain := range [][]string{e.rogue(t, testDocument).Chain(testA), rp.Chain(testA), nil} {
			client, err = get(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), e)
			require.NoError(t, err)
			assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
			assert.True(t, e.record(t, testDocument).IssuedAt.Before(e.f.Now()))
		}

		e.f.SetNow(e.f.Now().Add(time.Minute))

		// What the entity publishes is broken: its stored key speaks for it, and that of another party does not.
		e.documents(t, func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") })

		for _, tc := range []struct {
			entity   *federationtest.Entity
			replaced bool
		}{{e.rogue(t, testDocument), false}, {rp, true}} {
			client, err = get(oauth2.WithOpenIDFederationTrustChain(t.Context(), tc.entity.Chain(testA), nil), e)
			require.NoError(t, err)
			assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
			assert.Equal(t, tc.replaced, e.record(t, testDocument).IssuedAt.Equal(e.f.Now()))
		}
	})

	t.Run("ShouldNotRegisterFromTheTrustChainWhetherOrNotDocumentsApply", func(t *testing.T) {
		for _, tc := range documentConfigs {
			t.Run(tc.name, func(t *testing.T) {
				e := setup(t, http.NotFound)

				tc.mutate(e)

				rp := e.f.AddEntity(testDocument, testA)
				rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

				_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), rp.Chain(testA), nil), testDocument)
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)
				assert.Nil(t, e.record(t, testDocument))
			})
		}
	})

	// The entity does not answer, and a key of its registration signed the later Trust Chain.
	t.Run("ShouldUseTheKeyOfTheRegistrationOnlyWhenDocumentsDoNotApply", func(t *testing.T) {
		for _, tc := range documentConfigs {
			t.Run(tc.name, func(t *testing.T) {
				e := setup(t, nil)

				rp := e.f.AddEntity(testDocument, testA)
				rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

				published := rp.Configuration()

				e.documents(t, func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) })

				tc.mutate(e)

				resolve := func(chain []string) (client oauth2.Client, err error) {
					return e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), testDocument)
				}

				_, err := resolve(rp.Chain(testA))
				require.NoError(t, err)

				e.f.SetNow(e.f.Now().Add(time.Second))
				e.f.Fail(testHostDocument, http.StatusServiceUnavailable)

				_, err = resolve(rp.Chain(testA))
				require.NoError(t, err)
				assert.Equal(t, tc.applies, e.record(t, testDocument).IssuedAt.Before(e.f.Now()))
			})
		}
	})
}

// endedKeys are the limits of what the key of a stored registration confirms, while the entity publishes nothing usable.
var endedKeys = []struct {
	name   string
	before func(t *testing.T, e *testEnv)
	after  time.Duration
	known  bool
}{
	{"ShouldConfirmWithTheKeyOfARegistrationWhichExpiredLessThanADayAgo", beforeOldRegistration, time.Minute + evidenceLifespan - time.Second, true},
	{"ShouldNotConfirmWithTheKeyOfARegistrationWhichExpiredADayAgo", beforeOldRegistration, time.Minute + evidenceLifespan, false},
	{"ShouldConfirmWithAKeyWhichDidNotExpire", beforeKeyExpires, time.Hour - time.Second, true},
	{"ShouldNotConfirmWithAKeyWhichExpired", beforeKeyExpires, time.Hour, false},
}

// beforeOldRegistration keeps the registrations which are to be removed, as when the storage fails.
func beforeOldRegistration(_ *testing.T, e *testEnv) {
	e.rp.SetLifetime(time.Minute)
	e.fault("prune", errors.New("not available"))
}

// beforeKeyExpires ends the key of the entity after an hour, and the registration before that.
func beforeKeyExpires(t *testing.T, e *testEnv) {
	t.Helper()

	e.rp.SetLifetime(time.Minute)

	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(e.rp.Configuration(), ".")[1])
	require.NoError(t, err)

	var claims struct {
		JWKS struct {
			Keys []map[string]any `json:"keys"`
		} `json:"jwks"`
	}

	require.NoError(t, json.Unmarshal(payload, &claims))

	claims.JWKS.Keys[0]["exp"] = e.f.Now().Add(time.Hour).Unix()

	e.rp.SetClaim("jwks", claims.JWKS)
}

// foreign returns a federation with the keys of the Trust Anchor A and of a leaf of it, in which the leaf has
// subordinates. The leaf serves them to the federation of the test.
func (e *testEnv) foreign(t *testing.T) (g *federationtest.Federation) {
	t.Helper()

	g = federationtest.New(t)
	g.SetNow(e.f.Now())
	g.AddEntity(testA)
	g.AddEntity(testLeaf, testA)

	e.f.Handle(testHostLeaf, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		response, err := g.HTTPClient().Get(testLeaf + r.URL.RequestURI())
		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)

			return
		}

		defer response.Body.Close()

		rw.Header().Set("Content-Type", response.Header.Get("Content-Type"))
		rw.WriteHeader(response.StatusCode)

		_, _ = io.Copy(rw, response.Body)
	}))

	return g
}

// rogue returns an entity with the identifier of the victim, keys of the attacker and the leaf as its superior.
func (e *testEnv) rogue(t *testing.T, victim string) (entity *federationtest.Entity) {
	t.Helper()

	entity = e.foreign(t).AddEntity(victim, testLeaf)

	// The fixture gives the first key of an entity the same value every time.
	entity.RotateKey()
	entity.RotateKey()

	entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(map[string]any{
		"redirect_uris": []string{testAttacker},
		"jwks":          map[string]any{"keys": []any{testKey(t, "attacker", "sig")}},
	})})

	return entity
}

// documents publishes a Client ID Metadata Document, with the location at the well-known path below it.
func (e *testEnv) documents(t *testing.T, location http.HandlerFunc) {
	t.Helper()

	documents, err := cimd.NewResolver(cimd.Config{Storage: storage.NewMemoryStore(), HTTPClient: e.f.HTTPClient(), Validators: []oauth2.ClientRegistrationValidator{}})
	require.NoError(t, err)

	e.provider.ClientIDMetadataDocumentResolver = documents
	e.provider.OpenIDFederationClientResolver = e.resolver

	e.f.Handle(testHostDocument, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/client" {
			location(rw, r)

			return
		}

		rw.Header().Set("Content-Type", "application/json")

		_ = json.NewEncoder(rw).Encode(map[string]any{"client_id": testDocument, "redirect_uris": []string{testDocumentCallback}})
	}))
}

// renew replaces the resolver by one with the present config and no memory.
func (e *testEnv) renew(t *testing.T) {
	t.Helper()

	var err error

	e.resolver, err = NewResolver(e.config)
	require.NoError(t, err)
}

// testAbort ends the connection in the body of a response, as the client repeats a request which had none.
func testAbort(rw http.ResponseWriter, _ *http.Request) {
	rw.Header().Set("Content-Length", "1024")

	testWriteStatement(rw, "a.b.c")

	_ = http.NewResponseController(rw).Flush()

	panic(http.ErrAbortHandler)
}

func testSuperior(configuration, statement string) (handler http.Handler) {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == federation.WellKnownPath {
			testWriteStatement(rw, configuration)

			return
		}

		testWriteStatement(rw, statement)
	})
}

type testTypes struct{}

func (testTypes) GetOpenIDFederationClientRegistrationTypes(context.Context) (types []string) {
	return []string{oauth2.OpenIDFederationRegistrationTypeAutomatic}
}
