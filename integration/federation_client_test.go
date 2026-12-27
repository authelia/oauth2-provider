// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/federationclient"
	"authelia.com/provider/oauth2/handler/oidfed"
)

func TestFederationClientAutomaticRegistration(t *testing.T) {
	discovered := federationDiscovery(federationFetcherStatements, 1, federationRP, federationIntermediate, federationAnchor)

	confirmed := map[string]int{
		federationFetcherStatements + " " + federationRP + federation.WellKnownPath:           1,
		federationFetcherStatements + " " + federationIntermediate + federation.WellKnownPath: 1,
	}

	own := federationDiscovery(federationFetcherParty, 1, federationRP, federationIntermediate, federationAnchor)

	testCases := []struct {
		name     string
		send     func(login *federationLogin) (response *federationResponse)
		provider map[string]int
		party    map[string]int
		pushed   int
	}{
		{"ShouldSendTheRequestObject", func(login *federationLogin) (response *federationResponse) {
			return login.get(login.object(false, false))
		}, discovered, nil, 0},
		{"ShouldSendTheRequestObjectWithItsTrustChain", func(login *federationLogin) (response *federationResponse) {
			return login.get(login.object(true, false))
		}, confirmed, own, 0},
		{"ShouldSendTheRequestObjectWithBothTrustChains", func(login *federationLogin) (response *federationResponse) {
			return login.get(login.object(true, true))
		}, confirmed, own, 0},
		{"ShouldPostTheRequestObjectWithBothTrustChains", func(login *federationLogin) (response *federationResponse) {
			return login.post(login.object(true, true))
		}, confirmed, own, 0},
		{"ShouldPushTheParameters", func(login *federationLogin) (response *federationResponse) {
			return login.get(login.push(login.parameters()))
		}, discovered, nil, 1},
		{"ShouldPushTheRequestObjectWithBothTrustChains", func(login *federationLogin) (response *federationResponse) {
			return login.get(login.push(login.object(true, true)))
		}, confirmed, own, 1},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env, party := newFederationApplication(t, store())

				login := party.login()
				assert.Nil(t, login.registration)

				login.complete(tc.send(login))

				registration := env.stored()
				assert.Equal(t, oauth2.OpenIDFederationRegistrationTypeAutomatic, registration.RegistrationType)
				assert.Equal(t, login.provider.TrustAnchor, registration.TrustAnchor)

				login = party.login()
				login.complete(tc.send(login))

				expected := federationRequests(
					tc.provider,
					tc.party,
					federationDiscovery(federationFetcherParty, 1, federationOP, federationAnchor),
					map[string]int{
						federationFetcherApplication + " " + federationOP + "/auth":           2,
						federationFetcherApplication + " " + federationOP + tokenRelativePath: 4,
						federationFetcherApplication + " " + federationOP + "/jwks.json":      4,
					},
				)

				if tc.pushed != 0 {
					expected[federationFetcherApplication+" "+federationOP+"/par"] = 2 * tc.pushed
				}

				assert.Equal(t, expected, party.fetched())
			})
		}
	})
}

func TestFederationClientAutomaticRegistrationUpdate(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		testCases := []struct {
			name    string
			chained bool
		}{
			{"ShouldResolveTheKeysAgainWithoutATrustChain", false},
			{"ShouldUseTheLaterTrustChain", true},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationClockSkew)

				login := party.login()
				login.complete(login.get(login.object(true, false)))

				first := env.stored()

				env.advance(30 * time.Second)

				party.replaceProtocolKey()
				require.NoError(t, party.entity.Refresh(t.Context()))

				login = party.login()
				login.complete(login.get(login.object(tc.chained, false)))

				assert.NotEqual(t, first.Version, env.stored().Version)
				assert.NotEqual(t, first.Metadata.JSONWebKeys, env.stored().Metadata.JSONWebKeys)
			})
		}
	})
}

func TestFederationClientExplicitRegistration(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		testCases := []struct {
			name, method string
			secret       bool
			send         func(login *federationLogin) (response *federationResponse)
			path         string
		}{
			{"ShouldAuthenticateWithItsKey", "private_key_jwt", false, func(login *federationLogin) (response *federationResponse) {
				return login.get(login.parameters())
			}, ""},
			{"ShouldAuthenticateWithItsKeyAndPushTheRequestObject", "private_key_jwt", false, func(login *federationLogin) (response *federationResponse) {
				return login.get(login.push(login.object(true, true)))
			}, "/par"},
			{"ShouldAuthenticateWithTheSecret", "client_secret_basic", true, func(login *federationLogin) (response *federationResponse) {
				return login.get(login.parameters())
			}, ""},
			{"ShouldAuthenticateWithTheSecretAndPushTheParameters", "client_secret_basic", true, func(login *federationLogin) (response *federationResponse) {
				return login.get(login.push(login.parameters()))
			}, "/par"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

				party.explicit(tc.method)

				login := party.login()

				registration := login.registration
				require.NotNil(t, registration)
				assert.Equal(t, tc.secret, registration.ClientSecret != "")
				assert.Equal(t, env.stored().ID, registration.ClientID)
				assert.Equal(t, env.stored().TrustAnchor, registration.TrustAnchor)
				assert.Equal(t, env.stored().ExpiresAt.Unix(), registration.ExpiresAt.Unix())
				assert.Equal(t, oauth2.OpenIDFederationRegistrationTypeExplicit, env.stored().RegistrationType)

				login.complete(tc.send(login))

				expected := federationRequests(
					federationDiscovery(federationFetcherParty, 2, federationOP, federationAnchor),
					federationDiscovery(federationFetcherParty, 1, federationRP, federationIntermediate, federationAnchor),
					map[string]int{
						federationFetcherStatements + " " + federationRP + federation.WellKnownPath:           1,
						federationFetcherStatements + " " + federationIntermediate + federation.WellKnownPath: 1,
						federationFetcherClient + " " + federationOP + federationRegisterPath:                 1,
						federationFetcherApplication + " " + federationOP + "/auth":                           1,
						federationFetcherApplication + " " + federationOP + tokenRelativePath:                 2,
						federationFetcherApplication + " " + federationOP + "/jwks.json":                      2,
					},
				)

				if tc.path != "" {
					expected[federationFetcherApplication+" "+federationOP+tc.path] = 1
				}

				if strings.Contains(tc.name, "RequestObject") {
					expected = federationRequests(expected, federationDiscovery(federationFetcherParty, 1, federationRP, federationIntermediate, federationAnchor))
				}

				assert.Equal(t, expected, party.fetched())

				again := party.login()
				assert.Equal(t, registration, again.registration)
				again.complete(tc.send(again))
				assert.Equal(t, 1, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
			})
		}
	})
}

func TestFederationClientExplicitRegistrationRenewal(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, method := range []string{"private_key_jwt", "client_secret_basic"} {
			t.Run(method, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

				party.explicit(method)

				former := party.login()
				response := former.get(former.parameters())
				former.accept(response)

				env.advance(time.Second)

				const replaced = federationRP + "/replaced"

				party.metadata = federationMembers(party.metadata, map[string]any{"redirect_uris": []string{replaced}})
				require.NoError(t, party.entity.Refresh(t.Context()))

				registration, err := party.client.Register(t.Context(), former.provider, party.request(nil))
				require.NoError(t, err)
				assert.Equal(t, former.registration, registration)

				registration = party.register(former.provider, former.registration)
				assert.NotEqual(t, former.registration.Response, registration.Response)
				assert.Equal(t, []any{replaced}, registration.Metadata["redirect_uris"])

				same, err := party.client.Register(t.Context(), former.provider, party.request(former.registration))
				require.NoError(t, err)
				assert.Equal(t, registration, same)
				assert.Equal(t, 2, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])

				form := former.exchange()

				if method == "client_secret_basic" {
					assert.NotEqual(t, former.registration.ClientSecret, registration.ClientSecret)
					assertFederationRefusal(t, former.token(form), http.StatusUnauthorized, "invalid_client")
				}

				former.registration = registration

				tokens := former.token(form)
				require.Equal(t, http.StatusOK, tokens.status, tokens.raw)

				refused := former.get(former.parameters())
				assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_request")

				party.callback = replaced

				login := party.login()
				assert.Equal(t, registration, login.registration)
				login.complete(login.get(login.parameters()))
			})
		}
	})
}

func TestFederationClientRegistrationLost(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range []struct {
			method string
			status int
		}{
			{"private_key_jwt", http.StatusBadRequest},
			{"client_secret_basic", http.StatusUnauthorized},
		} {
			t.Run(tc.method, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

				party.explicit(tc.method)

				login := party.login()
				login.accept(login.get(login.parameters()))

				require.NoError(t, env.store.DeleteOpenIDFederationRegistration(t.Context(), federationRP))

				env.advance(time.Second)

				lost := party.login()
				assert.Equal(t, login.registration, lost.registration)

				assertFederationRefusal(t, login.token(login.exchange()), tc.status, "invalid_client")
				assertFederationRefusal(t, lost.pushed(lost.parameters()), tc.status, "invalid_client")

				assertFederationRefusal(t, lost.get(lost.parameters()), http.StatusBadRequest, "invalid_client")

				registration := party.register(login.provider, login.registration)

				same, err := party.client.Register(t.Context(), lost.provider, party.request(lost.registration))
				require.NoError(t, err)
				assert.Equal(t, registration, same)
				assert.Equal(t, 2, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])

				login.registration = registration

				tokens := login.token(login.exchange())
				require.Equal(t, http.StatusOK, tokens.status, tokens.raw)

				lost.registration = registration
				lost.complete(lost.get(lost.push(lost.parameters())))
			})
		}
	})
}

func TestFederationClientRegistrationResponseLost(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env, party := newFederationApplication(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

		party.explicit("client_secret_basic")

		login := party.login()
		login.accept(login.get(login.parameters()))

		before := env.stored()

		env.advance(time.Second)

		env.federation.Handle(federationHostOP, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path != federationRegisterPath {
				env.provider.Config.Handler.ServeHTTP(rw, r)

				return
			}

			env.provider.Config.Handler.ServeHTTP(httptest.NewRecorder(), r)
			rw.WriteHeader(http.StatusBadGateway)
		}))

		_, err := party.client.Register(t.Context(), login.provider, party.request(login.registration))
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)
		require.NotEqual(t, before.Version, env.stored().Version)

		env.federation.Handle(federationHostOP, env.provider.Config.Handler)

		former := party.login()
		assert.Equal(t, login.registration, former.registration)
		assertFederationRefusal(t, login.token(login.exchange()), http.StatusUnauthorized, "invalid_client")

		env.advance(time.Second)

		login.registration = party.register(login.provider, nil)

		tokens := login.token(login.exchange())
		require.Equal(t, http.StatusOK, tokens.status, tokens.raw)
		assert.Equal(t, 3, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
	})
}

func TestFederationClientRegistrationExpired(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, method := range []string{"private_key_jwt", "client_secret_basic"} {
			t.Run(method, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes("explicit"), withFederationClientSecret, withFederationClockSkew)

				party.explicit(method)

				env.anchor.SetLifetime(federationShortLifetime)

				login := party.login()
				login.accept(login.get(login.parameters()))

				env.advance(federationShortLifetime - time.Second)

				registration, err := party.client.Registration(t.Context(), login.provider)
				require.NoError(t, err)
				assert.Equal(t, login.registration, registration)

				refresh := login.refresh(login.accepted(login.token(login.exchange())))
				refresh = login.refresh(login.accepted(login.token(refresh)))

				env.advance(time.Second)

				assert.Equal(t, env.federation.Now().Unix(), registration.ExpiresAt.Unix())

				_, err = party.client.Registration(t.Context(), login.provider)
				require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

				_, err = party.client.ClientAssertion(t.Context(), login.provider, federationclient.ClientAssertionOptions{Registration: registration})
				require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

				refused := login.get(login.parameters())
				assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
				assert.Contains(t, refused.text("error_description"), "register again")

				if method == "client_secret_basic" {
					assertFederationRefusal(t, login.token(refresh), http.StatusUnauthorized, "invalid_client")
				}

				provider := party.provider()

				_, err = party.client.Registration(t.Context(), provider)
				require.ErrorIs(t, err, federationclient.ErrNotRegistered)

				next := party.login()
				assert.NotEqual(t, registration.Response, next.registration.Response)
				assert.Equal(t, env.stored().ExpiresAt.Unix(), next.registration.ExpiresAt.Unix())

				login.accepted(next.token(refresh))
				next.complete(next.get(next.parameters()))

				assert.Equal(t, 2, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
			})
		}
	})
}

func TestFederationClientProviderKey(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		t.Run("ShouldRegisterWithTheNewKey", func(t *testing.T) {
			env, party := newFederationApplication(t, store(), withFederationTypes("explicit"))

			party.explicit("private_key_jwt")

			login := party.login()
			login.complete(login.get(login.parameters()))

			env.advance(time.Second)
			env.op.RotateKey()
			require.NoError(t, env.entity.Refresh(t.Context()))

			login = party.login()
			login.complete(login.get(login.parameters()))

			registration := party.register(login.provider, login.registration)
			assert.NotEqual(t, federationHeaderOf(t, login.registration.Response)["kid"], federationHeaderOf(t, registration.Response)["kid"])
			assert.Equal(t, federationHeaderOf(t, party.published(federationOP))["kid"], federationHeaderOf(t, registration.Response)["kid"])

			login = party.login()
			assert.Equal(t, registration, login.registration)
			assert.NotEqual(t, registration.TrustChain, login.provider.TrustChain)
			login.complete(login.get(login.object(false, false)))
		})

		t.Run("ShouldAcceptThePeerTrustChainWithTheFormerKey", func(t *testing.T) {
			env, party := newFederationApplication(t, store())

			provider := party.provider()

			env.advance(time.Second)
			env.op.RotateKey()
			require.NoError(t, env.entity.Refresh(t.Context()))

			login := party.login()
			assert.Equal(t, provider, login.provider)
			login.complete(login.get(login.object(true, true)))
		})
	})
}

func TestFederationClientIntermediate(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, types := range []string{"automatic", "explicit"} {
			t.Run(types, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes(types), func(env *federationEnv, _ *oauth2.Config, _ *oidfed.Config) {
					env.superiors = []string{federationIntermediate}
				})

				party.metadata = federationMembers(party.metadata, map[string]any{"contacts": []string{"rp@example"}, "scope": "openid offline profile", "organization_name": "Party"})
				require.NoError(t, party.entity.Refresh(t.Context()))

				if types == "explicit" {
					party.explicit("private_key_jwt")
				}

				env.anchor.SetPolicyFor(federationIntermediate, federation.MetadataPolicy{
					federation.EntityTypeOpenIDProvider: {
						"token_endpoint_auth_methods_supported":       {"subset_of": json.RawMessage(`["private_key_jwt"]`)},
						"request_object_signing_alg_values_supported": {"subset_of": json.RawMessage(`["ES256"]`)},
					},
					federation.EntityTypeOpenIDRelyingParty: {
						"contacts":                     {"add": json.RawMessage(`["anchor@example"]`)},
						"grant_types":                  {"add": json.RawMessage(`["implicit"]`)},
						"id_token_signed_response_alg": {"default": json.RawMessage(`"RS256"`), "one_of": json.RawMessage(`["RS256", "ES256"]`)},
						"organization_name":            {"essential": json.RawMessage(`true`)},
						"scope":                        {"superset_of": json.RawMessage(`["openid"]`)},
					},
				})

				env.intermediate.SetPolicyFor(federationRP, federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {
					"client_name": {"value": json.RawMessage(`"Intermediate"`)},
					"contacts":    {"add": json.RawMessage(`["intermediate@example"]`)},
				}})

				login := party.login()
				require.Len(t, login.provider.TrustChain, 4)
				assert.Equal(t, []any{"private_key_jwt"}, login.provider.Metadata["token_endpoint_auth_methods_supported"])

				login.complete(login.get(login.object(true, true)))

				assert.Contains(t, party.keys, federationclient.ProtocolKeyRequest{Provider: federationOP, Purpose: federationclient.ProtocolKeyPurposeRequestObject, Algorithms: []string{"ES256"}})

				registration := env.stored()
				assert.Equal(t, federationAnchor, registration.TrustAnchor)
				assert.Equal(t, "Intermediate", registration.Metadata.ClientName)
				assert.ElementsMatch(t, []string{"rp@example", "anchor@example", "intermediate@example"}, registration.Metadata.Contacts)

				if types == "explicit" {
					assert.Equal(t, "Intermediate", login.registration.Metadata["client_name"])
					assert.ElementsMatch(t, []any{"rp@example", "anchor@example", "intermediate@example"}, login.registration.Metadata["contacts"])
					assert.Equal(t, "openid offline", login.registration.Metadata["scope"])
					assert.NotContains(t, login.registration.Metadata["grant_types"], "implicit")
				}
			})
		}
	})
}

func TestFederationClientTrustAnchors(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, types := range []string{"automatic", "explicit"} {
			for _, common := range []string{federationAnchor, federationOtherAnchor} {
				t.Run(types+" "+common, func(t *testing.T) {
					env, party := newFederationApplication(t, store(), withFederationTypes(types), withFederationOtherAnchor)

					party.join(common)

					if types == "explicit" {
						party.explicit("private_key_jwt")
					}

					party.trust(federationAnchor, federationOtherAnchor)

					candidates, err := party.client.CommonTrustAnchors(t.Context(), party.provider())
					require.NoError(t, err)
					require.ElementsMatch(t, []string{federationAnchor, federationOtherAnchor}, candidates)

					for _, candidate := range candidates {
						_, err = party.client.TrustChain(t.Context(), candidate)

						if candidate == common {
							require.NoError(t, err)

							continue
						}

						require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

						if types == "explicit" {
							provider, err := party.client.Provider(t.Context(), federationOP, federationclient.WithTrustAnchors(candidate))
							require.NoError(t, err)

							_, err = party.client.Register(t.Context(), provider, party.request(nil))
							require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
							require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)

							env.advance(time.Second)
						}
					}

					party.options = []federationclient.ProviderOption{federationclient.WithTrustAnchors(common)}

					login := party.login()
					require.Equal(t, common, login.provider.TrustAnchor)

					login.complete(login.get(login.object(true, true)))

					assert.Equal(t, common, env.stored().TrustAnchor)

					if types == "explicit" {
						assert.Equal(t, common, login.registration.TrustAnchor)
						assert.Equal(t, 1, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
					}
				})
			}
		}
	})
}

func TestFederationClientSelectedTrustAnchor(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, types := range []string{"automatic", "explicit"} {
			for _, selected := range []string{federationAnchor, federationOtherAnchor} {
				t.Run(types+" "+selected, func(t *testing.T) {
					env, party := newFederationApplication(t, store(), withFederationTypes(types), withFederationOtherAnchor)

					superior := env.federation.AddEntity("https://superior.example", federationAnchor, federationOtherAnchor)
					party.join(superior.ID())

					if types == "explicit" {
						party.explicit("private_key_jwt")
					}

					party.trust(federationAnchor, federationOtherAnchor)
					party.options = []federationclient.ProviderOption{federationclient.WithTrustAnchors(selected)}

					login := party.login()
					require.Equal(t, selected, login.provider.TrustAnchor)

					login.complete(login.get(login.object(true, true)))
					assert.Equal(t, selected, env.stored().TrustAnchor)

					if types == "automatic" {
						return
					}

					env.advance(time.Second)

					renewed := party.register(login.provider, login.registration)
					assert.Equal(t, selected, renewed.TrustAnchor)
					assert.Equal(t, selected, env.stored().TrustAnchor)
				})
			}
		}
	})
}

func TestFederationClientTrustAnchorHints(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, trusted := range []string{federationAnchor, federationOtherAnchor} {
			t.Run(trusted, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationOtherAnchor, func(env *federationEnv, _ *oauth2.Config, resolver *oidfed.Config) {
					env.anchorHints = []string{trusted}
					resolver.Chains = env.chains(federationFetcherStatements, env.federation.Entity(trusted).TrustAnchor())
				})

				party.join(federationAnchor, federationOtherAnchor)
				party.trust(federationAnchor, federationOtherAnchor)

				login := party.login()
				assert.Equal(t, trusted, login.provider.TrustAnchor)

				candidates, err := party.client.CommonTrustAnchors(t.Context(), login.provider)
				require.NoError(t, err)
				assert.Equal(t, []string{trusted}, candidates)

				login.complete(login.get(login.object(true, true)))
				assert.Equal(t, trusted, env.stored().TrustAnchor)
			})
		}
	})
}

func TestFederationClientRequiredTrustChain(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, types := range []string{"automatic", "explicit"} {
			t.Run(types, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes(types), withFederationClockSkew, func(_ *federationEnv, _ *oauth2.Config, resolver *oidfed.Config) {
					resolver.RequireTrustChain = true
					resolver.MaxLifespan = federationShortLifetime
				})

				if types == "explicit" {
					party.explicit("private_key_jwt")
				}

				login := party.login()

				if types == "automatic" {
					assertFederationRefusal(t, login.get(login.object(false, false)), http.StatusBadRequest, "invalid_client")
				} else {
					assert.Equal(t, env.federation.Now().Add(federationShortLifetime).Unix(), login.registration.ExpiresAt.Unix())
					assert.True(t, login.registration.ExpiresAt.Before(login.provider.ExpiresAt))
				}

				login.complete(login.get(login.object(true, true)))

				env.advance(federationShortLifetime)

				login = party.login()
				login.complete(login.get(login.object(true, true)))

				for name := range party.fetched() {
					assert.NotContains(t, name, federationFetcherStatements+" "+federationAnchor)
				}

				if types == "explicit" {
					assert.Equal(t, 2, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
				}
			})
		}
	})
}

func TestFederationClientEntity(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env, party := newFederationApplication(t, store(), withFederationTypes("explicit"))

		party.explicit("private_key_jwt")

		var used []any

		register := func(keys int) {
			t.Helper()

			var replaces *federationclient.Registration

			provider := party.provider()

			if len(used) != 0 {
				var err error

				replaces, err = party.client.Registration(t.Context(), provider)
				require.NoError(t, err)
			}

			env.advance(time.Second)

			party.register(provider, replaces)

			login := party.login()
			login.complete(login.get(login.parameters()))

			configuration, err := party.entity.EntityConfiguration(t.Context())
			require.NoError(t, err)
			assert.Equal(t, configuration, party.published(federationRP))

			statement, err := federation.ParseEntityStatement(configuration, federation.KindEntityStatement, env.federation.Options())
			require.NoError(t, err)
			require.Len(t, statement.JWKS.Keys, keys)

			requested := party.sent[len(party.sent)-1]
			assert.Equal(t, federationHeaderOf(t, configuration)["kid"], federationHeaderOf(t, requested)["kid"])
			assert.Equal(t, configuration, federationHeaderOf(t, requested)["trust_chain"].([]any)[0])

			used = append(used, federationHeaderOf(t, requested)["kid"])
		}

		register(1)

		env.rp.AddKey()
		require.NoError(t, party.entity.Refresh(t.Context()))
		register(2)

		env.rp.SignWithNewKey()
		require.NoError(t, party.entity.Refresh(t.Context()))
		register(2)

		env.rp.RemoveOldKeys()
		require.NoError(t, party.entity.Refresh(t.Context()))
		register(1)

		assert.Equal(t, used[0], used[1])
		assert.NotEqual(t, used[1], used[2])
		assert.Equal(t, used[2], used[3])
	})
}

func TestFederationClientRefusesUntrustedProvider(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, types := range []string{"automatic", "explicit"} {
			t.Run(types, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes(types))

				if types == "explicit" {
					party.explicit("private_key_jwt")
				}

				trusted := party.provider()

				before := party.fetched()

				env.federation.AddEntity(federationOtherAnchor)
				party.trust(federationOtherAnchor)

				_, err := party.client.Provider(t.Context(), federationOP)
				require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

				for _, provider := range []*federationclient.Provider{nil, {EntityID: federationOP, Metadata: trusted.Metadata, TrustAnchor: federationOtherAnchor, ExpiresAt: trusted.ExpiresAt}, trusted} {
					object, err := party.client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Claims: map[string]any{"response_type": "code"}})
					require.Error(t, err)
					assert.Empty(t, object)

					assertion, err := party.client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{})
					require.Error(t, err)
					assert.Empty(t, assertion)

					registration, err := party.client.Register(t.Context(), provider, party.request(nil))
					require.Error(t, err)
					require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
					assert.Nil(t, registration)
				}

				assert.Nil(t, env.found())
				assert.Empty(t, party.keys)

				assert.Equal(t, federationRequests(before, map[string]int{
					federationFetcherParty + " " + federationOP + federation.WellKnownPath:     1,
					federationFetcherParty + " " + federationAnchor + federation.WellKnownPath: 1,
				}), party.fetched())
			})
		}
	})
}

func TestFederationClientProviderLeft(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		t.Run("automatic", func(t *testing.T) {
			env, party := newFederationApplication(t, store(), withFederationClockSkew)

			env.anchor.SetLifetime(federationShortLifetime)

			login := party.login()
			login.complete(login.get(login.object(false, false)))

			env.anchor.RemoveSubordinate(federationOP)

			env.advance(federationShortLifetime - time.Second)

			login = party.login()
			login.accept(login.get(login.object(false, false)))

			env.advance(time.Second)

			_, err := party.client.Provider(t.Context(), federationOP)
			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

			_, err = party.client.RequestObject(t.Context(), login.provider, federationclient.RequestObjectOptions{})
			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

			_, err = party.client.ClientAssertion(t.Context(), login.provider, federationclient.ClientAssertionOptions{})
			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		})

		t.Run("explicit", func(t *testing.T) {
			env, party := newFederationApplication(t, store(), withFederationTypes("explicit"))

			party.explicit("private_key_jwt")

			login := party.login()
			login.complete(login.get(login.parameters()))

			env.advance(time.Second)
			env.anchor.RemoveSubordinate(federationOP)

			_, err := party.client.Register(t.Context(), login.provider, party.request(login.registration))
			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
			require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)

			assert.Equal(t, 1, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
		})
	})
}

func TestFederationClientUnknownRelyingParty(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		t.Run("ShouldBeRefusedByTheProviderWithoutATrustChain", func(t *testing.T) {
			env, party := newFederationApplication(t, store())

			env.intermediate.RemoveSubordinate(federationRP)

			_, err := party.client.TrustChain(t.Context(), federationAnchor)
			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

			login := party.login()

			assertFederationRefusal(t, login.get(login.object(false, false)), http.StatusBadRequest, "invalid_client")
			assertFederationRefusal(t, login.pushed(login.parameters()), http.StatusBadRequest, "invalid_trust_chain")

			login.code = "a"
			assertFederationRefusal(t, login.token(login.exchange()), http.StatusBadRequest, "invalid_client")

			assert.Nil(t, env.found())
		})

		t.Run("ShouldNotAskForARegistration", func(t *testing.T) {
			env, party := newFederationApplication(t, store(), withFederationTypes("explicit"))

			party.explicit("private_key_jwt")

			env.intermediate.RemoveSubordinate(federationRP)

			_, err := party.client.Register(t.Context(), party.provider(), party.request(nil))
			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
			require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)

			assert.Zero(t, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
			assert.Nil(t, env.found())
		})

		for _, types := range []string{"automatic", "explicit"} {
			t.Run("ShouldBeRefusedByTheProviderWhichDoesNotTrustTheAnchor "+types, func(t *testing.T) {
				env, party := newFederationApplication(t, store(), withFederationTypes(types), withFederationOtherAnchor, func(env *federationEnv, _ *oauth2.Config, resolver *oidfed.Config) {
					resolver.Chains = env.chains(federationFetcherStatements, env.anchor.TrustAnchor())
				})

				party.join(federationOtherAnchor)
				party.trust(federationOtherAnchor)
				party.refusals = true

				if types == "automatic" {
					login := party.login()

					assertFederationRefusal(t, login.get(login.object(true, true)), http.StatusBadRequest, "invalid_client")

					assertFederationRefusal(t, login.pushed(login.object(true, false)), http.StatusBadRequest, "invalid_trust_chain")
					assertFederationRefusal(t, login.pushed(login.object(true, true)), http.StatusNotFound, "invalid_trust_anchor")
					assert.Nil(t, env.found())

					return
				}

				party.explicit("private_key_jwt")

				_, err := party.client.Register(t.Context(), party.provider(), party.request(nil))
				require.ErrorIs(t, err, federation.ErrInvalidTrustAnchor)
				require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)

				refusal, ok := errors.AsType[*federation.EndpointError](err)
				require.True(t, ok, "%+v", err)
				assert.Equal(t, "invalid_trust_anchor", refusal.Code)
				assert.Equal(t, 1, party.fetched()[federationFetcherClient+" "+federationOP+federationRegisterPath])
				assert.Nil(t, env.found())
			})
		}
	})
}

type federationApplication struct {
	t   *testing.T
	env *federationEnv

	client    *federationclient.Client
	storage   federationclient.Storage
	entity    *entity.Entity
	key       *jose.JSONWebKey
	agent     *http.Client
	superiors []string
	metadata  map[string]any
	callback  string
	options   []federationclient.ProviderOption

	registers bool

	refusals bool

	errs     *federationErrors
	mu       sync.Mutex
	keys     []federationclient.ProtocolKeyRequest
	sent     []string
	sequence int
}

func withFederationClockSkew(_ *federationEnv, config *oauth2.Config, _ *oidfed.Config) {
	config.JWTClockSkew = time.Minute
}

func newFederationApplication(t *testing.T, store federationStore, options ...federationOption) (env *federationEnv, party *federationApplication) {
	t.Helper()

	reported := &federationErrors{}

	env = newFederationEnv(t, store, append([]federationOption{func(_ *federationEnv, _ *oauth2.Config, resolver *oidfed.Config) {
		resolver.OnError = reported.add
	}}, options...)...)

	party = &federationApplication{
		t:         t,
		env:       env,
		storage:   federationclient.NewMemoryStorage(),
		agent:     env.client(federationFetcherApplication).HTTPClient,
		superiors: []string{federationIntermediate},
		callback:  federationCallback,
		errs:      &federationErrors{},
		metadata: map[string]any{
			"client_name":                "Party",
			"client_registration_types":  []string{"automatic"},
			"redirect_uris":              []string{federationCallback},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
			"token_endpoint_auth_method": "private_key_jwt",
			"scope":                      "openid offline",
		},
	}

	party.agent.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	party.replaceProtocolKey()
	party.publish()
	party.trust(federationAnchor)

	t.Cleanup(func() {
		assert.Empty(t, party.errs.all())

		if !party.refusals {
			assert.Empty(t, reported.all())
		}
	})

	return env, party
}

func (a *federationApplication) publish() {
	a.t.Helper()

	var err error

	a.entity, err = entity.New(entity.Config{
		EntityID:       a.env.rp.ID(),
		Signer:         federationSigner{a.env.rp},
		AuthorityHints: func(context.Context) ([]string, error) { return a.superiors, nil },
		Metadata: func(context.Context) (federation.Metadata, error) {
			return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: a.metadata}, nil
		},
		OnError: a.errs.add,
		Options: a.env.federation.Options(),
	})
	require.NoError(a.t, err)

	router := http.NewServeMux()
	router.HandleFunc(federation.WellKnownPath, a.entity.ServeEntityConfiguration)

	a.env.federation.Handle(strings.TrimPrefix(a.env.rp.ID(), "https://"), router)
}

func (a *federationApplication) trust(anchors ...string) {
	a.t.Helper()

	trusted := make([]federation.TrustAnchor, 0, len(anchors))

	for _, anchor := range anchors {
		trusted = append(trusted, a.env.federation.Entity(anchor).TrustAnchor())
	}

	client := a.env.client(federationFetcherClient)

	next := client.HTTPClient.Transport

	client.HTTPClient.Transport = federationTransport(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}

		r.Body = io.NopCloser(bytes.NewReader(body))

		a.mu.Lock()
		a.sent = append(a.sent, string(body))
		a.mu.Unlock()

		return next.RoundTrip(r)
	})

	var err error

	a.client, err = federationclient.New(federationclient.Config{
		EntityID:     a.env.rp.ID(),
		Signer:       federationSigner{a.env.rp},
		ProtocolKeys: a.protocolKey,
		Chains:       a.env.chains(federationFetcherParty, trusted...),
		HTTPClient:   client,
		Storage:      a.storage,
		OnError:      a.errs.add,
	})
	require.NoError(a.t, err)
}

func (a *federationApplication) join(superiors ...string) {
	a.t.Helper()

	a.env.rp = a.env.federation.AddEntity("https://party.example", superiors...)
	a.superiors = superiors

	a.publish()
}

func (a *federationApplication) explicit(method string) {
	a.t.Helper()

	a.registers = true
	a.metadata = federationMembers(a.metadata, map[string]any{"client_registration_types": []string{"explicit"}, "token_endpoint_auth_method": method})

	require.NoError(a.t, a.entity.Refresh(a.t.Context()))
}

func (a *federationApplication) replaceProtocolKey() {
	a.t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(a.t, err)

	a.sequence++

	a.key = &jose.JSONWebKey{Key: private, KeyID: fmt.Sprintf("protocol-%d", a.sequence), Algorithm: string(jose.ES256), Use: "sig"}
	a.metadata = federationMembers(a.metadata, map[string]any{"jwks": &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{a.key.Public()}}})
}

func (a *federationApplication) protocolKey(_ context.Context, request federationclient.ProtocolKeyRequest) (key *jose.JSONWebKey, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.keys = append(a.keys, request)

	if len(request.Algorithms) != 0 && !slices.Contains(request.Algorithms, a.key.Algorithm) {
		return nil, fmt.Errorf("no key for the algorithms %v", request.Algorithms)
	}

	return a.key, nil
}

func (a *federationApplication) provider() (provider *federationclient.Provider) {
	a.t.Helper()

	provider, err := a.client.Provider(a.t.Context(), federationOP, a.options...)
	require.NoError(a.t, err)

	return provider
}

func (a *federationApplication) request(replaces *federationclient.Registration) (request federationclient.RegistrationRequest) {
	return federationclient.RegistrationRequest{Metadata: a.metadata, AuthorityHints: a.superiors, Replaces: replaces, PeerTrustChain: true}
}

func (a *federationApplication) register(provider *federationclient.Provider, replaces *federationclient.Registration) (registration *federationclient.Registration) {
	a.t.Helper()

	a.mu.Lock()
	before := len(a.sent)
	a.mu.Unlock()

	registration, err := a.client.Register(a.t.Context(), provider, a.request(replaces))
	require.NoError(a.t, err)

	a.mu.Lock()
	sent := slices.Clone(a.sent)
	a.mu.Unlock()

	require.Len(a.t, sent, before+1)

	request := sent[before]

	configuration, err := a.entity.EntityConfiguration(a.t.Context())
	require.NoError(a.t, err)

	chain := federationChainOf(a.t, request, "trust_chain")
	require.Greater(a.t, len(chain), 1)
	assert.Equal(a.t, configuration, chain[0])

	assert.Equal(a.t, registration.TrustChain, federationChainOf(a.t, request, "peer_trust_chain"))

	return registration
}

func (a *federationApplication) login() (login *federationLogin) {
	a.t.Helper()

	login = &federationLogin{party: a, provider: a.provider(), callback: a.callback, state: rand.Text(), nonce: rand.Text(), verifier: rand.Text() + rand.Text()}

	if !a.registers {
		return login
	}

	var err error

	if login.registration, err = a.client.Registration(a.t.Context(), login.provider); errors.Is(err, federationclient.ErrNotRegistered) {
		login.registration, err = a.register(login.provider, nil), nil
	}

	require.NoError(a.t, err)

	return login
}

func (a *federationApplication) published(id string) (configuration string) {
	a.t.Helper()

	configuration, err := a.env.chains(federationFetcherOrdinary, a.env.anchor.TrustAnchor()).EntityConfiguration(a.t.Context(), id)
	require.NoError(a.t, err)

	return configuration
}

func (a *federationApplication) fetched() (requests map[string]int) {
	a.t.Helper()

	requests = map[string]int{}

	for name, count := range a.env.fetched() {
		if strings.HasPrefix(name, federationFetcherApplication+" ") {
			name, _, _ = strings.Cut(name, "?")
		}

		requests[name] += count
	}

	return requests
}

type federationLogin struct {
	party        *federationApplication
	provider     *federationclient.Provider
	registration *federationclient.Registration
	callback     string
	state        string
	nonce        string
	verifier     string
	code         string
	refreshed    bool
}

func (l *federationLogin) clientID() (id string) {
	if l.registration != nil {
		return l.registration.ClientID
	}

	return l.party.env.rp.ID()
}

func (l *federationLogin) parameters() (form url.Values) {
	challenge := sha256.Sum256([]byte(l.verifier))

	return url.Values{
		"client_id":             {l.clientID()},
		"response_type":         {"code"},
		"redirect_uri":          {l.callback},
		"scope":                 {"openid offline"},
		"state":                 {l.state},
		"nonce":                 {l.nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
}

func (l *federationLogin) object(chained, peer bool) (form url.Values) {
	l.party.t.Helper()

	options := federationclient.RequestObjectOptions{Claims: map[string]any{}, PeerTrustChain: peer, Registration: l.registration}

	for name, values := range l.parameters() {
		options.Claims[name] = values[0]
	}

	var err error

	if chained {
		options.TrustChain, err = l.party.client.TrustChain(l.party.t.Context(), l.provider.TrustAnchor)
		require.NoError(l.party.t, err)
	}

	object, err := l.party.client.RequestObject(l.party.t.Context(), l.provider, options)
	require.NoError(l.party.t, err)

	var expected, expectedPeer []string

	if chained {
		expected = options.TrustChain
	}

	if peer {
		expectedPeer = l.provider.TrustChain
	}

	assert.Equal(l.party.t, expected, federationChainOf(l.party.t, object, "trust_chain"))
	assert.Equal(l.party.t, expectedPeer, federationChainOf(l.party.t, object, "peer_trust_chain"))

	return url.Values{"client_id": {l.clientID()}, "request": {object}}
}

func (l *federationLogin) endpoint(name string) (endpoint string) {
	l.party.t.Helper()

	endpoint, _ = l.provider.Metadata[name].(string)
	require.NotEmpty(l.party.t, endpoint, name)

	return endpoint
}

func (l *federationLogin) send(method, location, secret string, form url.Values) (response *federationResponse) {
	l.party.t.Helper()

	var body io.Reader

	if form != nil {
		body = strings.NewReader(form.Encode())
	}

	request, err := http.NewRequestWithContext(l.party.t.Context(), method, location, body)
	require.NoError(l.party.t, err)

	if form != nil {
		request.Header.Set("Content-Type", federationFormType)
	}

	if secret != "" {
		request.SetBasicAuth(url.QueryEscape(l.clientID()), url.QueryEscape(secret))
	}

	return l.party.env.doWith(l.party.agent, request)
}

func (l *federationLogin) get(form url.Values) (response *federationResponse) {
	l.party.t.Helper()

	return l.send(http.MethodGet, l.endpoint("authorization_endpoint")+"?"+form.Encode(), "", nil)
}

func (l *federationLogin) post(form url.Values) (response *federationResponse) {
	l.party.t.Helper()

	return l.send(http.MethodPost, l.endpoint("authorization_endpoint"), "", form)
}

func (l *federationLogin) authenticated(location string, form url.Values) (response *federationResponse) {
	l.party.t.Helper()

	if l.registration != nil && l.registration.Metadata["token_endpoint_auth_method"] == "client_secret_basic" {
		return l.send(http.MethodPost, location, l.registration.ClientSecret, form)
	}

	assertion, err := l.party.client.ClientAssertion(l.party.t.Context(), l.provider, federationclient.ClientAssertionOptions{Registration: l.registration})
	require.NoError(l.party.t, err)

	form = maps.Clone(form)

	form.Set("client_id", l.clientID())
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)

	return l.send(http.MethodPost, location, "", form)
}

func (l *federationLogin) pushed(form url.Values) (response *federationResponse) {
	l.party.t.Helper()

	return l.authenticated(l.endpoint("pushed_authorization_request_endpoint"), form)
}

func (l *federationLogin) push(form url.Values) (parameters url.Values) {
	l.party.t.Helper()

	response := l.pushed(form)
	require.Equal(l.party.t, http.StatusCreated, response.status, response.raw)

	return url.Values{"client_id": {l.clientID()}, "request_uri": {response.text("request_uri")}}
}

func (l *federationLogin) accept(response *federationResponse) {
	l.party.t.Helper()

	require.Equal(l.party.t, http.StatusSeeOther, response.status, response.raw)
	require.Equal(l.party.t, l.callback, response.location)
	require.Equal(l.party.t, l.state, response.query.Get("state"), response.query)
	require.Equal(l.party.t, l.provider.EntityID, response.query.Get("iss"))

	l.code = response.query.Get("code")

	require.NotEmpty(l.party.t, l.code, response.query)
}

func (l *federationLogin) exchange() (form url.Values) {
	return url.Values{"grant_type": {"authorization_code"}, "code": {l.code}, "redirect_uri": {l.callback}, "code_verifier": {l.verifier}}
}

func (l *federationLogin) refresh(tokens *federationResponse) (form url.Values) {
	l.party.t.Helper()

	require.NotEmpty(l.party.t, tokens.text("refresh_token"))

	l.refreshed = true

	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.text("refresh_token")}}
}

func (l *federationLogin) token(form url.Values) (response *federationResponse) {
	l.party.t.Helper()

	return l.authenticated(l.endpoint("token_endpoint"), form)
}

func (l *federationLogin) accepted(response *federationResponse) (tokens *federationResponse) {
	t := l.party.t

	t.Helper()

	require.Equal(t, http.StatusOK, response.status, response.raw)
	require.NotEmpty(t, response.text("access_token"))

	require.Contains(t, l.provider.Metadata["id_token_signing_alg_values_supported"], "RS256")

	token, err := jose.ParseSignedCompact(response.text("id_token"), []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)

	var keys jose.JSONWebKeySet

	require.NoError(t, json.Unmarshal([]byte(l.send(http.MethodGet, l.endpoint("jwks_uri"), "", nil).raw), &keys))

	key := keys.Key(token.Signatures[0].Header.KeyID)
	require.Len(t, key, 1)

	payload, err := token.Verify(key[0])
	require.NoError(t, err)

	var claims struct {
		Issuer    string   `json:"iss"`
		Subject   string   `json:"sub"`
		Audience  []string `json:"aud"`
		ExpiresAt int64    `json:"exp"`
		Nonce     string   `json:"nonce"`
	}

	require.NoError(t, json.Unmarshal(payload, &claims))

	require.Equal(t, l.provider.EntityID, claims.Issuer)
	require.Equal(t, []string{l.clientID()}, claims.Audience)
	require.Equal(t, federationSubject, claims.Subject)
	require.Greater(t, claims.ExpiresAt, time.Now().Unix())

	// OpenID Connect Core 1.0, Section 12.2: an ID Token of a refresh should not have the nonce.
	if l.refreshed {
		require.Contains(t, []string{"", l.nonce}, claims.Nonce)
	} else {
		require.Equal(t, l.nonce, claims.Nonce)
	}

	return response
}

func (l *federationLogin) complete(response *federationResponse) {
	l.party.t.Helper()

	l.accept(response)

	l.accepted(l.token(l.refresh(l.accepted(l.token(l.exchange())))))
}

type federationErrors struct {
	mu   sync.Mutex
	errs []error
}

func (e *federationErrors) add(_ context.Context, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.errs = append(e.errs, err)
}

func (e *federationErrors) all() (errs []error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	return slices.Clone(e.errs)
}

func federationDiscovery(fetcher string, count int, path ...string) (requests map[string]int) {
	requests = map[string]int{}

	for i, id := range path {
		requests[fetcher+" "+id+federation.WellKnownPath] = count

		if i != 0 {
			requests[fetcher+" "+id+federationtest.FetchPath+"?sub="+url.QueryEscape(path[i-1])] = count
		}
	}

	return requests
}

func federationRequests(sets ...map[string]int) (requests map[string]int) {
	requests = map[string]int{}

	for _, set := range sets {
		for name, count := range set {
			requests[name] += count
		}
	}

	return requests
}

func federationChainOf(t *testing.T, compact, name string) (chain []string) {
	t.Helper()

	value, ok := federationHeaderOf(t, compact)[name]
	if !ok {
		return nil
	}

	statements, ok := value.([]any)
	require.True(t, ok, "%T", value)

	for _, statement := range statements {
		chain = append(chain, statement.(string))
	}

	return chain
}

func federationHeaderOf(t *testing.T, compact string) (header map[string]any) {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &header))

	return header
}
