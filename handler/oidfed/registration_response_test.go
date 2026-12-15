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
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

var explicitStores = map[string]func() oauth2.Storage{
	"Memory":          func() oauth2.Storage { return storage.NewMemoryStore() },
	"HydratingMemory": func() oauth2.Storage { return storage.NewHydratingMemoryStore() },
}

// TestExplicitRegistrationResponse reads the response of Section 12.2.3.
func TestExplicitRegistrationResponse(t *testing.T) {
	t.Run("ShouldAnswerWithARegistrationEntityStatement", func(t *testing.T) {
		hints := func(id string) func(claims map[string]any) {
			return func(claims map[string]any) { claims["authority_hints"] = []string{id} }
		}

		for _, tc := range []struct {
			name             string
			have             func(t *testing.T, e *explicitEnv) (contentType string, body []byte)
			anchor, superior string
		}{
			{"Discovered", func(t *testing.T, e *explicitEnv) (string, []byte) {
				return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, nil))
			}, testA, testA},
			{"DiscoveredThroughAnIntermediate", func(t *testing.T, e *explicitEnv) (string, []byte) {
				return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, hints(testIM), nil))
			}, testB, testIM},
			{"Body", func(t *testing.T, e *explicitEnv) (string, []byte) {
				return e.body(t, append([]string{e.request(t, e.rp, nil, nil)}, e.rp.Chain(testB)[1:]...))
			}, testB, testIM},
			{"BodyWithoutTheAnchor", func(t *testing.T, e *explicitEnv) (string, []byte) {
				return e.body(t, append([]string{e.request(t, e.rp, nil, nil)}, e.rp.Chain(testA)[1:2]...))
			}, testA, testA},
			{"Header", func(t *testing.T, e *explicitEnv) (string, []byte) {
				return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, map[string]any{"trust_chain": e.rp.Chain(testB)}))
			}, testB, testIM},
			{"PeerHeader", func(t *testing.T, e *explicitEnv) (string, []byte) {
				return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, map[string]any{"peer_trust_chain": e.op.Chain(testB)}))
			}, testB, testIM},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newExplicitEnv(t)

				contentType, body := tc.have(t, e)

				recorder := e.send(t, contentType, string(body))

				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
				assert.Equal(t, "application/explicit-registration-response+jwt", recorder.Header().Get("Content-Type"))
				assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
				assert.Equal(t, "no-cache", recorder.Header().Get("Pragma"))
				assert.Equal(t, strconv.Itoa(recorder.Body.Len()), recorder.Header().Get("Content-Length"))

				compact := recorder.Body.String()

				_, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, e.f.Options())
				require.Error(t, err)

				response := e.parse(t, compact)

				assert.Equal(t, testOP, response.Issuer)
				assert.Equal(t, testRP, response.Subject)
				assert.Equal(t, []string{testRP}, response.Audience)
				assert.Equal(t, tc.anchor, response.TrustAnchor)
				assert.Equal(t, []string{tc.superior}, response.AuthorityHints)
				assert.Equal(t, e.f.Now().Unix(), response.IssuedAt)

				key, err := e.op.Signer().SigningKey(t.Context())
				require.NoError(t, err)

				header, claims := testParts(t, compact)
				assert.Equal(t, map[string]any{"typ": "explicit-registration-response+jwt", "alg": header["alg"], "kid": key.KeyID}, header)
				assert.Equal(t, []string{"aud", "authority_hints", "exp", "iat", "iss", "jwks", "metadata", "sub", "trust_anchor"}, slices.Sorted(maps.Keys(claims)))
				assert.Equal(t, testRP, claims["aud"])

				stored := e.record(t, testRP)
				assert.Equal(t, tc.anchor, stored.TrustAnchor)
				assert.Equal(t, stored.ExpiresAt.Unix(), response.ExpiresAt)
			})
		}
	})

	// Nobody makes the response larger than the request by the characters of a name.
	t.Run("ShouldNotEscapeTheCharactersOfHTML", func(t *testing.T) {
		sizes := map[string]int{}

		for _, character := range []string{"a", "<"} {
			e := newExplicitEnv(t)

			e.setMetadata(map[string]any{"client_name": strings.Repeat(character, 6000), "organization_name": strings.Repeat(character, 6000)})

			_, recorder := e.accept(t, e.request(t, e.rp, nil, nil))

			sizes[character] = recorder.Body.Len()
		}

		assert.Equal(t, sizes["a"], sizes["<"])
	})

	// The shape is that of Figure 76.
	t.Run("ShouldTellTheMetadataWhichIsRegistered", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) {
			e.config.Scopes = []string{"openid", "profile"}
			e.config.Filter = filterFunc(func(metadata *oauth2.ClientRegistrationMetadata) error {
				metadata.Audience = []string{"https://api.example"}

				if metadata.Extra == nil {
					metadata.Extra = map[string]any{}
				}

				// The entity is told what its superiors left of these, and nothing of the operator.
				metadata.Extra["operator_note"] = "internal"
				metadata.Extra["organization_name"] = "internal"
				metadata.Extra["keywords"] = []any{"internal"}
				metadata.Extra["client_registration_types"] = []any{"internal"}
				metadata.Extra["signed_jwks_uri"] = "https://internal.example/jwks"
				metadata.Extra["client_name#ja"] = "internal"
				metadata.Extra["client_name#de"] = "internal"

				return nil
			})
		})

		e.setMetadata(map[string]any{
			"client_name":                     "Wiki",
			"contacts":                        []string{"ops@rp.example"},
			"subject_type":                    "public",
			"scope":                           "openid profile admin",
			"grant_types":                     []string{"authorization_code", "refresh_token", "client_credentials"},
			"resource":                        []string{"https://other.example"},
			"client_registration_types":       []string{"explicit"},
			"organization_name":               "Example",
			"organization_name#ja":            "J",
			"organization_uri":                "https://rp.example/organization",
			"display_name":                    "Wiki of Example",
			"description":                     "A wiki",
			"keywords":                        []any{"wiki", "example"},
			"information_uri":                 "https://rp.example/information",
			"client_name#ja":                  "W",
			"client_name#":                    "a",
			"subject_type#ja":                 "a",
			"unknown":                         "a",
			"unknown#ja":                      "a",
			"client_id":                       "other",
			"client_secret":                   "chosen",
			"registration_access_token":       "chosen",
			"registration_client_uri":         "https://rp.example/registration",
			"id_token_encrypted_response_alg": "RSA-OAEP-256",
			"backchannel_logout_uri":          testRP + "/logout",
		})

		response, recorder := e.accept(t, e.request(t, e.rp, nil, nil))

		key, err := json.Marshal(e.key)
		require.NoError(t, err)

		var member any

		require.NoError(t, json.Unmarshal(key, &member))

		want := map[string]any{
			"client_id":                             testRP,
			"client_id_issued_at":                   float64(e.f.Now().Unix()),
			"client_name":                           "Wiki",
			"client_name#ja":                        "W",
			"client_registration_types":             []any{"explicit"},
			"organization_name":                     "Example",
			"organization_name#ja":                  "J",
			"organization_uri":                      "https://rp.example/organization",
			"display_name":                          "Wiki of Example",
			"description":                           "A wiki",
			"keywords":                              []any{"wiki", "example"},
			"information_uri":                       "https://rp.example/information",
			"contacts":                              []any{"ops@rp.example"},
			"subject_type":                          "public",
			"scope":                                 "openid profile",
			"grant_types":                           []any{"authorization_code", "refresh_token"},
			"response_types":                        []any{"code"},
			"redirect_uris":                         []any{testCallback},
			"token_endpoint_auth_method":            "private_key_jwt",
			"jwks":                                  map[string]any{"keys": []any{member}},
			"audience":                              []any{"https://api.example"},
			"application_type":                      "web",
			"id_token_signed_response_alg":          "RS256",
			"id_token_encrypted_response_alg":       "RSA-OAEP-256",
			"id_token_encrypted_response_enc":       "A128CBC-HS256",
			"backchannel_logout_uri":                testRP + "/logout",
			"backchannel_logout_session_required":   false,
			"require_auth_time":                     false,
			"require_signed_request_object":         false,
			"require_pushed_authorization_requests": false,
			"tls_client_certificate_bound_access_tokens": false,
			"dpop_bound_access_tokens":                   false,
		}

		_, claims := testParts(t, recorder.Body.String())
		assert.Equal(t, map[string]any{"openid_relying_party": want}, claims["metadata"])
		assert.Contains(t, response.Metadata, federation.EntityTypeOpenIDRelyingParty)

		stored := e.record(t, testRP)
		assert.Equal(t, "internal", stored.Metadata.Extra["operator_note"])
		assert.NotContains(t, recorder.Body.String(), "internal")
		assert.Empty(t, stored.Metadata.ApplicationType)
	})

	t.Run("ShouldNotReplaceAValueWithADefault", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.Validators = []oauth2.ClientRegistrationValidator{} })
		e.setMetadata(map[string]any{
			"application_type":             "native",
			"redirect_uris":                []string{"example.app:/callback"},
			"id_token_signed_response_alg": "ES256",
			"require_auth_time":            true,
			"dpop_bound_access_tokens":     true,
		})

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

		metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]
		assert.Equal(t, "native", metadata["application_type"])
		assert.Equal(t, "ES256", metadata["id_token_signed_response_alg"])
		assert.Equal(t, true, metadata["require_auth_time"])
		assert.Equal(t, true, metadata["dpop_bound_access_tokens"])
		assert.NotContains(t, metadata, "backchannel_logout_session_required")
		assert.NotContains(t, metadata, "id_token_encrypted_response_enc")
	})

	t.Run("ShouldTellTheKeysOfASignedJWKSWhichAreRegistered", func(t *testing.T) {
		e := newExplicitEnv(t)

		location := "https://keys.example/jwks.jose"

		signed, err := federation.SignJWKS(t.Context(), e.rp.Signer(), testRP, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{e.key}}, time.Hour, e.f.Options())
		require.NoError(t, err)

		e.f.Handle("keys.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeJWKSet)

			_, _ = rw.Write([]byte(signed))
		}))

		e.setMetadata(map[string]any{"jwks": nil, "signed_jwks_uri": location})

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

		metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]
		assert.Equal(t, location, metadata["signed_jwks_uri"])
		assert.Len(t, testObject(metadata["jwks"])["keys"], 1)
	})

	t.Run("ShouldRegisterNothingWhenTheMetadataCanNotBeEncoded", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) {
			e.config.Validators = []oauth2.ClientRegistrationValidator{}
			e.config.Filter = filterFunc(func(metadata *oauth2.ClientRegistrationMetadata) error {
				metadata.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{}}}

				return nil
			})
		})

		signer := &testSigner{Signer: e.op.Signer()}
		e.handler.config.Signer = signer

		e.refused(t, e.request(t, e.rp, nil, nil), http.StatusInternalServerError, "server_error")
		assert.Zero(t, signer.signatures.Load())
		assert.Nil(t, e.record(t, testRP))
	})

	// No Trust Chain which begins with a request has only that statement.
	t.Run("ShouldRequireASuperior", func(t *testing.T) {
		e := newExplicitEnv(t)

		_, err := e.handler.respond(t.Context(), &enrollment{}, &federation.TrustChain{Statements: []*federation.EntityStatement{{}}}, &oauth2.OpenIDFederationRegistration{ID: testRP}, "")
		require.ErrorIs(t, err, oauth2.ErrServerError)
	})

	// The policy of the superiors decides after the request was made.
	t.Run("ShouldTellWhatThePolicyLeft", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.a.SetPolicyFor(testRP, redirectPolicy(testTailored))

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))
		assert.Equal(t, []any{testTailored}, response.Metadata[federation.EntityTypeOpenIDRelyingParty]["redirect_uris"])
	})

	// A Filter which takes a value away takes it out of the response.
	t.Run("ShouldNotTellAnInformationalParameterWhichIsNotRegistered", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) {
			e.config.Filter = filterFunc(func(metadata *oauth2.ClientRegistrationMetadata) error {
				metadata.LogoURI, metadata.Contacts = "", nil

				return nil
			})
		})
		e.setMetadata(map[string]any{"logo_uri": testRP + "/logo", "policy_uri": testRP + "/policy", "contacts": []string{"ops@rp.example"}})

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

		metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]
		assert.NotContains(t, metadata, "logo_uri")
		assert.NotContains(t, metadata, "contacts")
		assert.Equal(t, testRP+"/policy", metadata["policy_uri"])
	})

	// A superior does not permit the entity to be a Relying Party.
	t.Run("ShouldNotRegisterMetadataOfAnotherEntityType", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.rp.SetMetadata(federation.Metadata{
			federation.EntityTypeOpenIDRelyingParty: e.metadata(nil),
			federation.EntityTypeOAuthClient:        e.metadata(nil),
		})

		permitted := []string{federation.EntityTypeOAuthClient}
		e.a.SetConstraintsFor(testRP, &federation.Constraints{AllowedEntityTypes: &permitted})

		e.refused(t, e.request(t, e.rp, nil, map[string]any{"trust_chain": e.rp.Chain(testA)}), http.StatusBadRequest, "invalid_metadata")
		assert.Nil(t, e.record(t, testRP))
	})
}

// TestExplicitRegistrationResponseProcessing has a Relying Party which follows Section 12.2.5.
func TestExplicitRegistrationResponseProcessing(t *testing.T) {
	raw := func(value string) json.RawMessage { return json.RawMessage(value) }

	relyingParty := func(e *explicitEnv) map[string]any {
		return e.metadata(map[string]any{
			"client_registration_types": []string{"explicit"},
			"organization_name":         "Example",
			"client_name#ja":            "W",
		})
	}

	t.Run("ShouldAcceptTheResponse", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			metadata func(e *explicitEnv) federation.Metadata
			policy   federation.MetadataPolicy
		}{
			{"RelyingParty", func(e *explicitEnv) federation.Metadata {
				return federation.Metadata{"openid_relying_party": relyingParty(e)}
			}, nil},
			{"MoreEntityTypes", func(e *explicitEnv) federation.Metadata {
				return federation.Metadata{
					"openid_relying_party": relyingParty(e),
					"oauth_client":         e.metadata(nil),
					"federation_entity":    {"organization_name": "Example"},
					"other":                {"a": map[string]any{"b": 1}},
					"empty":                {},
				}
			}, federation.MetadataPolicy{"federation_entity": {"contacts": {"value": raw(`["ops@a.example"]`)}}, "absent": {"a": {"value": raw(`"b"`)}}}},
			{"EssentialParameters", func(e *explicitEnv) federation.Metadata {
				return federation.Metadata{"openid_relying_party": relyingParty(e)}
			}, federation.MetadataPolicy{"openid_relying_party": {
				"client_registration_types": {"essential": raw(`true`), "superset_of": raw(`["explicit"]`)},
				"organization_name":         {"essential": raw(`true`)},
				"client_name#ja":            {"essential": raw(`true`)},
				"information_uri":           {"default": raw(`"https://a.example/rp"`), "essential": raw(`true`)},
			}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newExplicitEnv(t)
				e.rp.SetMetadata(tc.metadata(e))

				if tc.policy != nil {
					e.a.SetPolicyFor(testRP, tc.policy)
				}

				request := e.request(t, e.rp, nil, nil)

				response, _ := e.accept(t, request)

				e.follow(t, request, response)

				for entityType, parameters := range response.Metadata {
					if entityType != federation.EntityTypeOpenIDRelyingParty {
						assert.NotContains(t, parameters, "client_id")
						assert.NotContains(t, parameters, "application_type")
					}
				}

				if tc.name == "MoreEntityTypes" {
					assert.Equal(t, []any{"ops@a.example"}, response.Metadata["federation_entity"]["contacts"])
				}
			})
		}
	})

	// A signed_jwks_uri which a superior requires.
	t.Run("ShouldAcceptTheResponseWithASignedJWKS", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.setMetadata(map[string]any{"jwks": nil, "signed_jwks_uri": "https://keys.example/jwks.jose"})

		signed := e.signJWKS(t, e.rp, testRP, time.Hour, e.key)

		e.f.Handle("keys.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeJWKSet)

			_, _ = rw.Write([]byte(signed))
		}))

		e.a.SetPolicyFor(testRP, federation.MetadataPolicy{"openid_relying_party": {"signed_jwks_uri": {"essential": raw(`true`)}}})

		request := e.request(t, e.rp, nil, nil)

		response, _ := e.accept(t, request)

		e.follow(t, request, response)
	})

	t.Run("ShouldLeaveOutATypeWhichASuperiorDoesNotPermit", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.rp.SetMetadata(federation.Metadata{
			"openid_relying_party": relyingParty(e),
			"oauth_client":         e.metadata(nil),
			"other":                {"a": "b"},
		})

		permitted := []string{"openid_relying_party", "other"}
		e.a.SetConstraintsFor(testRP, &federation.Constraints{AllowedEntityTypes: &permitted})

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

		assert.Equal(t, []string{"openid_relying_party", "other"}, slices.Sorted(maps.Keys(response.Metadata)))
	})

	t.Run("ShouldRegisterOnlyTheRelyingParty", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.rp.SetMetadata(federation.Metadata{
			"openid_relying_party": relyingParty(e),
			"oauth_client":         e.metadata(map[string]any{"redirect_uris": []string{testTailored}, "client_name": "Other"}),
		})

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))
		assert.Equal(t, []any{testTailored}, response.Metadata["oauth_client"]["redirect_uris"])

		stored := e.record(t, testRP)
		assert.Equal(t, []string{testCallback}, stored.Metadata.RedirectURIs)
		assert.Empty(t, stored.Metadata.ClientName)
	})
}

// TestExplicitRegistrationResponseKeys compares the 'jwks' Claim of the response with that of the request.
func TestExplicitRegistrationResponseKeys(t *testing.T) {
	// A key has members which a jose.JSONWebKey does not keep, and the set has a key of a type which is not known.
	t.Run("ShouldCopyTheKeysOfTheRequest", func(t *testing.T) {
		e := newExplicitEnv(t)

		request := e.request(t, e.rp, func(claims map[string]any) {
			keys := testObject(claims["jwks"])["keys"].([]any)

			testObject(keys[0])["exp"] = e.f.Now().Add(time.Hour).Unix()
			testObject(keys[0])["note"] = "a<b>&c"
			testObject(claims["jwks"])["keys"] = append(keys, map[string]any{"kty": "NEW", "kid": "new", "v": 12345678901234567})
		}, nil)

		_, recorder := e.accept(t, request)

		assert.Equal(t, testClaim(t, request, "jwks"), testClaim(t, recorder.Body.String(), "jwks"))
	})

	// A response with such a key can not be signed, so the request is refused before anything is fetched.
	t.Run("ShouldRefuseKeysWhichCanNotBeCopied", func(t *testing.T) {
		for name, mutate := range map[string]func(claims map[string]any){
			"PrivateMemberOfAnUnknownKeyType": func(claims map[string]any) {
				set := testObject(claims["jwks"])
				set["keys"] = append(set["keys"].([]any), map[string]any{"kty": "NEW", "kid": "new", "d": "private"})
			},
			"KeyWhichDoesNotVerify": func(claims map[string]any) {
				testObject(testObject(claims["jwks"])["keys"].([]any)[0])["key_ops"] = []string{"sign"}
			},
		} {
			t.Run(name, func(t *testing.T) {
				e := newExplicitEnv(t)

				e.refused(t, e.request(t, e.rp, mutate, nil), http.StatusBadRequest, "invalid_request")
				assert.Zero(t, e.f.Requests(""))
				assert.Nil(t, e.record(t, testRP))
			})
		}
	})
}

// TestExplicitRegistrationResponseExpiry compares the three times at which the registration ends.
func TestExplicitRegistrationResponseExpiry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(e *testEnv)
		setup  func(e *explicitEnv)
		claims func(e *explicitEnv, claims map[string]any)
		want   time.Duration
	}{
		{name: "OfTheRequest", claims: func(e *explicitEnv, claims map[string]any) { claims["exp"] = e.f.Now().Add(time.Minute).Unix() }, want: time.Minute},
		{name: "OfASuperior", setup: func(e *explicitEnv) { e.a.SetLifetime(2 * time.Minute) }, want: 2 * time.Minute},
		{name: "OfTheMaxLifespan", mutate: func(e *testEnv) { e.config.MaxLifespan = 3 * time.Minute }, want: 3 * time.Minute},
		{name: "OfTheMaxLifespanWithinASecond", mutate: func(e *testEnv) { e.config.MaxLifespan = 3*time.Minute + 400*time.Millisecond }, want: 3 * time.Minute},
	} {
		// The time of a server is not a whole number of seconds.
		for _, fraction := range []time.Duration{0, 700 * time.Millisecond} {
			t.Run(tc.name+"/"+fraction.String(), func(t *testing.T) {
				var mutate []func(e *testEnv)

				if tc.mutate != nil {
					mutate = append(mutate, tc.mutate)
				}

				e := newExplicitEnv(t, mutate...)
				e.handler.config.AllowClientSecret = true
				e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})
				e.resolver.clock = testClockFunc(func() time.Time { return e.f.Now().Add(fraction) })

				if tc.setup != nil {
					tc.setup(e)
				}

				response, _ := e.accept(t, e.request(t, e.rp, func(claims map[string]any) {
					if tc.claims != nil {
						tc.claims(e, claims)
					}
				}, nil))

				want := e.f.Now().Add(tc.want)

				if tc.name == "OfTheMaxLifespanWithinASecond" && fraction != 0 {
					want = want.Add(time.Second)
				}

				stored := e.record(t, testRP)

				assert.True(t, want.Equal(stored.ExpiresAt), "%s %s", want, stored.ExpiresAt)
				assert.Equal(t, want.Unix(), response.ExpiresAt)
				assert.Equal(t, e.f.Now().Unix(), response.IssuedAt)
				assert.Equal(t, json.Number(strconv.FormatInt(want.Unix(), 10)), response.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_secret_expires_at"])

				client, err := e.resolve(t)
				require.NoError(t, err)
				assert.True(t, want.Equal(client.(*Client).ClientSecretExpiresAt))

				e.f.SetNow(want.Add(-time.Second))

				_, err = e.resolve(t)
				require.NoError(t, err)

				e.f.SetNow(want)

				_, err = e.resolve(t)
				requireUnregistered(t, err)
			})
		}
	}

	t.Run("ShouldRefuseARegistrationWhichEndsWithinTheSecond", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.MaxLifespan = 500 * time.Millisecond })

		e.refused(t, e.request(t, e.rp, nil, nil), http.StatusBadRequest, "invalid_trust_chain")
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldRefuseARegistrationWhichEndedWhileItWasMade", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })
		e.handler.config.AllowClientSecret = true
		e.handler.config.SecretStrategy = func(context.Context) (secret GeneratedClientSecret, err error) {
			e.f.SetNow(e.f.Now().Add(time.Minute))

			return GeneratedClientSecret{Digest: "digest", Plain: "plain"}, nil
		}
		e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})

		e.refused(t, e.request(t, e.rp, nil, nil), http.StatusBadRequest, "invalid_trust_chain")
		assert.Nil(t, e.record(t, testRP))
	})
}

// TestExplicitRegistrationSigner has a response which can not be signed, for which nothing is stored.
func TestExplicitRegistrationSigner(t *testing.T) {
	other := testSigningKey(t, "other")

	for _, tc := range []struct {
		name string
		sign func(end func(), signer federation.Signer) *testSigner
		code string
		slow bool
	}{
		{"WhichFails", func(_ func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, before: func(context.Context) error { return errors.New("signer hidden") }}
		}, "server_error", false},
		{"WhichPanics", func(_ func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, before: func(context.Context) error { panic("signer hidden") }}
		}, "server_error", false},
		{"WhichEndsTheGoroutine", func(_ func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, before: func(context.Context) error {
				runtime.Goexit()

				return nil
			}}
		}, "server_error", false},
		{"WhichIsSlow", func(_ func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, before: func(ctx context.Context) error {
				<-ctx.Done()

				return ctx.Err()
			}}
		}, "temporarily_unavailable", true},
		{"WhichIsSlowAndSigns", func(_ func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, before: func(ctx context.Context) error {
				<-ctx.Done()

				return nil
			}}
		}, "temporarily_unavailable", true},
		{"WhoseRequestEnds", func(end func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, before: func(context.Context) error {
				end()

				return nil
			}}
		}, "temporarily_unavailable", false},
		{"WhichDoesNotPublishItsKey", func(_ func(), signer federation.Signer) *testSigner {
			return &testSigner{Signer: signer, key: &other}
		}, "server_error", false},
	} {
		for _, stored := range []string{"", "automatic", "explicit"} {
			t.Run(tc.name+"/"+stored, func(t *testing.T) {
				l := &testErrors{}

				e := newExplicitEnv(t, func(e *testEnv) {
					e.types, e.config.OnError = []string{"automatic", "explicit"}, l.add
				})

				switch stored {
				case "automatic":
					_, err := e.resolve(t)
					require.NoError(t, err)
				case "explicit":
					e.accept(t, e.request(t, e.rp, nil, nil))
				}

				before := e.record(t, testRP)

				e.f.SetNow(e.f.Now().Add(time.Second))

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				signer := e.handler.config.Signer
				e.handler.config.Signer = tc.sign(cancel, signer)

				request := e.request(t, e.rp, redirect(testTailored), nil)

				// Only a signer which waits for the end of the time needs a short one.
				timeout := e.resolver.config.ResolutionTimeout

				if tc.slow {
					e.resolver.config.ResolutionTimeout = 200 * time.Millisecond
				}

				recorder := e.sendWith(ctx, federation.MediaTypeEntityStatement, request)
				assert.NotEqual(t, http.StatusOK, recorder.Code)
				assert.Contains(t, recorder.Body.String(), tc.code)
				assert.NotContains(t, recorder.Body.String(), "hidden")

				require.Eventually(t, func() bool { return e.active() == 0 }, 5*time.Second, time.Millisecond)
				assert.Equal(t, before, e.record(t, testRP))

				if tc.code == "server_error" {
					assert.Len(t, l.take(), 1)
				}

				// Nothing was registered, so that the same request is no replay.
				e.handler.config.Signer, e.resolver.config.ResolutionTimeout = signer, timeout

				e.accept(t, request)
				assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
			})
		}
	}

	for name, newStore := range explicitStores {
		t.Run(name+"/ShouldNotStoreARegistrationWhichExpiredWhileTheResponseWasSigned", func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) { e.store = newStore().(testStore) })

			e.accept(t, e.request(t, e.rp, nil, nil))

			before := e.record(t, testRP)

			e.f.SetNow(e.f.Now().Add(time.Second))

			request := e.request(t, e.rp, redirect(testTailored), nil)

			e.handler.config.Signer = &testSigner{Signer: e.op.Signer(), before: func(context.Context) error {
				e.f.SetNow(e.f.Now().Add(2 * federationtest.DefaultLifetime))

				return nil
			}}

			e.refused(t, request, http.StatusBadRequest, "invalid_trust_chain")
			require.Eventually(t, func() bool { return e.active() == 0 }, 5*time.Second, time.Millisecond)
			assert.Equal(t, before, e.record(t, testRP))
		})
	}

	t.Run("ShouldNotStoreWhenTheSignerReturnsAfterTheAnswer", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.ResolutionTimeout = 50 * time.Millisecond })

		hold := make(chan struct{})

		e.handler.config.Signer = &testSigner{Signer: e.op.Signer(), before: func(context.Context) error {
			<-hold

			return nil
		}}

		e.refused(t, e.request(t, e.rp, nil, nil), http.StatusServiceUnavailable, "temporarily_unavailable")
		close(hold)
		require.Eventually(t, func() bool { return e.active() == 0 }, 5*time.Second, time.Millisecond)
		assert.Nil(t, e.record(t, testRP))
	})

	// The steps of the replacement of a Federation Entity Key, which entity.Config describes.
	t.Run("ShouldSignWithTheKeyWhichTheSignerSelects", func(t *testing.T) {
		e := newExplicitEnv(t)

		old, err := e.op.Signer().SigningKey(t.Context())
		require.NoError(t, err)

		for _, step := range []func(){func() {}, e.op.AddKey, e.op.SignWithNewKey, e.op.RemoveOldKeys} {
			step()

			e.handler.config.Signer = e.op.Signer()
			e.f.SetNow(e.f.Now().Add(time.Second))

			want, err := e.op.Signer().SigningKey(t.Context())
			require.NoError(t, err)

			_, recorder := e.accept(t, e.request(t, e.rp, nil, nil))

			header, _ := testParts(t, recorder.Body.String())
			assert.Equal(t, want.KeyID, header["kid"])
		}

		last, err := e.op.Signer().SigningKey(t.Context())
		require.NoError(t, err)
		assert.NotEqual(t, old.KeyID, last.KeyID)
	})
}

// TestExplicitRegistrationSecret reads the client secret of the response.
func TestExplicitRegistrationSecret(t *testing.T) {
	for name, newStore := range explicitStores {
		for _, method := range []string{"client_secret_basic", "client_secret_post", ""} {
			t.Run(name+"/ShouldTellTheSecretOnceFor/"+method, func(t *testing.T) {
				e := newExplicitEnv(t, func(e *testEnv) { e.store = newStore().(testStore) })
				e.handler.config.AllowClientSecret = true

				overrides := map[string]any{"token_endpoint_auth_method": method}

				want := method

				if method == "" {
					overrides["token_endpoint_auth_method"], want = nil, "client_secret_basic"
				}

				e.setMetadata(overrides)

				response, recorder := e.accept(t, e.request(t, e.rp, nil, nil))

				metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]
				assert.Equal(t, want, metadata["token_endpoint_auth_method"])
				assert.Equal(t, json.Number(strconv.FormatInt(response.ExpiresAt, 10)), metadata["client_secret_expires_at"])

				secret, _ := metadata["client_secret"].(string)
				require.Len(t, secret, 43)

				stored := e.record(t, testRP)
				require.NoError(t, oauth2.NewBCryptClientSecret(stored.ClientSecretDigest).Compare(t.Context(), []byte(secret)))

				data, err := json.Marshal(stored)
				require.NoError(t, err)
				assert.NotContains(t, string(data), secret)

				_, payload := testParts(t, recorder.Body.String())
				data, err = json.Marshal(payload)
				require.NoError(t, err)
				assert.NotContains(t, string(data), stored.ClientSecretDigest)
				assert.NotContains(t, string(data), "digest")
			})
		}
	}

	// A Policy is given the Trust Chain before there is a secret, and may keep it.
	t.Run("ShouldNotTellTheSecretToAPolicy", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.handler.config.AllowClientSecret = true
		e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})

		response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

		secret, _ := response.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_secret"].(string)
		require.NotEmpty(t, secret)

		require.NotNil(t, e.chain)

		kept := e.chain.Metadata[federation.EntityTypeOpenIDRelyingParty]
		assert.NotEmpty(t, kept)
		assert.NotContains(t, kept, "client_secret")
		assert.NotContains(t, fmt.Sprint(e.chain.Metadata, e.chain.Raw()), secret)
	})

	t.Run("ShouldTellNoSecretWhenThereIsNone", func(t *testing.T) {
		for _, allow := range []bool{false, true} {
			e := newExplicitEnv(t)
			e.handler.config.AllowClientSecret = allow

			response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

			metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]
			assert.NotContains(t, metadata, "client_secret")
			assert.NotContains(t, metadata, "client_secret_expires_at")
		}
	})

	t.Run("ShouldRefuseAClientWhichNeedsASecretWithoutTheFlag", func(t *testing.T) {
		for _, method := range []any{"client_secret_basic", "client_secret_post", nil} {
			e := newExplicitEnv(t)
			e.setMetadata(map[string]any{"token_endpoint_auth_method": method})

			recorder := e.refused(t, e.request(t, e.rp, nil, nil), http.StatusBadRequest, "invalid_client_metadata")
			assert.NotContains(t, recorder.Body.String(), "client_secret\"")
			assert.Nil(t, e.record(t, testRP))
		}
	})

	// Another instance stores a registration between the read and the write each time.
	t.Run("ShouldTellTheSecretWhichIsStoredAfterTheWriteWasRepeated", func(t *testing.T) {
		for name, newStore := range explicitStores {
			t.Run(name, func(t *testing.T) {
				e := newExplicitEnv(t, func(e *testEnv) {
					e.store, e.types = newStore().(testStore), []string{"automatic", "explicit"}
				})
				e.handler.config.AllowClientSecret = true
				e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})

				e.accept(t, e.request(t, e.rp, nil, nil))

				stored := e.record(t, testRP)

				var writes atomic.Int32

				e.handler.config.Resolver = e.instance(t, func() {
					if writes.Add(1) < storeAttempts {
						assert.NoError(t, e.put(t.Context(), stored))
					}
				})

				signer := &testSigner{Signer: e.op.Signer()}
				e.handler.config.Signer = signer

				e.f.SetNow(e.f.Now().Add(time.Second))

				response, _ := e.accept(t, e.request(t, e.rp, redirect(testTailored), nil))

				record := e.record(t, testRP)

				metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]
				require.NoError(t, oauth2.NewBCryptClientSecret(record.ClientSecretDigest).Compare(t.Context(), []byte(metadata["client_secret"].(string))))
				assert.Equal(t, []string{testTailored}, record.Metadata.RedirectURIs)
				assert.Equal(t, []any{testTailored}, metadata["redirect_uris"])
				assert.Equal(t, record.ExpiresAt.Unix(), response.ExpiresAt)
				assert.Equal(t, int32(storeAttempts), writes.Load())
				assert.Equal(t, int32(1), signer.signatures.Load())
			})
		}
	})
}

// TestExplicitRegistrationReplaces registers an entity more than once.
func TestExplicitRegistrationReplaces(t *testing.T) {
	for name, newStore := range explicitStores {
		t.Run(name, func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) { e.store = newStore().(testStore) })
			e.handler.config.AllowClientSecret = true
			e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})

			first, _ := e.accept(t, e.request(t, e.rp, nil, nil))
			version := e.record(t, testRP).Version

			e.f.SetNow(e.f.Now().Add(time.Second))

			second, _ := e.accept(t, e.request(t, e.rp, redirect(testTailored), nil))

			record := e.record(t, testRP)
			assert.Equal(t, []string{testTailored}, record.Metadata.RedirectURIs)
			assert.NotEqual(t, version, record.Version)

			secret := func(response *federation.EntityStatement) (secret []byte) {
				return []byte(response.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_secret"].(string))
			}

			client, err := e.resolve(t)
			require.NoError(t, err)
			require.NoError(t, client.GetClientSecret().Compare(t.Context(), secret(second)))
			require.Error(t, client.GetClientSecret().Compare(t.Context(), secret(first)))
		})
	}

	// A response which was lost is followed by another request.
	t.Run("ShouldAcceptALaterRequestAfterALostResponse", func(t *testing.T) {
		e := newExplicitEnv(t)

		request := e.request(t, e.rp, nil, nil)

		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testOP+"/federation/register", strings.NewReader(request))
		r.Header.Set("Content-Type", federation.MediaTypeEntityStatement)

		e.handler.ServeHTTP(&brokenWriter{header: http.Header{}}, r)
		require.NotNil(t, e.record(t, testRP))

		e.refused(t, request, http.StatusBadRequest, "invalid_request")

		e.f.SetNow(e.f.Now().Add(time.Second))
		e.accept(t, e.request(t, e.rp, nil, nil))
	})
}

// TestExplicitRegistrationWithoutATimeOfTheRequest has a storage which lost the RequestedAt of an explicit registration.
func TestExplicitRegistrationWithoutATimeOfTheRequest(t *testing.T) {
	e := newExplicitEnv(t)

	request := e.request(t, e.rp, nil, nil)
	e.accept(t, request)

	stored := e.record(t, testRP)
	stored.RequestedAt = time.Time{}
	require.NoError(t, e.put(t.Context(), stored))

	e.refused(t, request, http.StatusBadRequest, "invalid_request")

	e.f.SetNow(e.f.Now().Add(time.Second))
	e.accept(t, e.request(t, e.rp, nil, nil))
}

// TestExplicitRegistrationWithoutATimeOfTheRequestThenAutomatic has a storage which lost the RequestedAt of an explicit
// registration which an automatic one then replaces.
func TestExplicitRegistrationWithoutATimeOfTheRequestThenAutomatic(t *testing.T) {
	both := func(e *testEnv) { e.types, e.config.MaxLifespan = []string{"automatic", "explicit"}, time.Minute }

	// The Entity Configuration of the second case is older than the request.
	for name, older := range map[string]bool{"ShouldRefuseTheRequestAgain": false, "ShouldRefuseTheRequestAgainAfterAnOlderEntityConfiguration": true} {
		t.Run(name, func(t *testing.T) {
			e := newExplicitEnv(t, both)

			request := e.request(t, e.rp, redirect(testTailored), nil)
			e.accept(t, request)

			stored := e.record(t, testRP)
			requested := stored.IssuedAt

			stored.RequestedAt = time.Time{}
			require.NoError(t, e.put(t.Context(), stored))

			if older {
				e.rp.SetClaim("iat", e.f.Now().Add(-time.Hour).Unix())
			}

			e.f.SetNow(e.f.Now().Add(2 * time.Minute))

			_, err := e.resolve(t)
			require.NoError(t, err)

			stored = e.record(t, testRP)
			require.Equal(t, "automatic", stored.RegistrationType)
			assert.True(t, stored.RequestedAt.Equal(requested), "%s is not %s", stored.RequestedAt, requested)

			e.refused(t, request, http.StatusBadRequest, "invalid_request")
			assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)
		})
	}

	t.Run("ShouldKeepTheLaterTimeOfTheRequest", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		e.accept(t, e.request(t, e.rp, nil, nil))

		stored := e.record(t, testRP)
		requested := stored.IssuedAt.Add(time.Second)

		stored.RequestedAt = requested
		require.NoError(t, e.put(t.Context(), stored))

		e.f.SetNow(e.f.Now().Add(2 * time.Minute))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.True(t, e.record(t, testRP).RequestedAt.Equal(requested))
	})

	// The IssuedAt of an automatic registration is not the time of a request.
	t.Run("ShouldNotCarryTheTimeOfAnAutomaticRegistration", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(10 * time.Second))

		request := e.request(t, e.rp, nil, nil)

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		stored := e.record(t, testRP)
		require.Equal(t, "automatic", stored.RegistrationType)
		require.Equal(t, uint64(2), stored.Version)
		assert.True(t, stored.RequestedAt.IsZero())

		e.accept(t, request)
		e.refused(t, request, http.StatusBadRequest, "invalid_request")
	})
}

// TestExplicitRegistrationLookup resolves the client of an explicit registration.
func TestExplicitRegistrationLookup(t *testing.T) {
	for name, newStore := range explicitStores {
		t.Run(name+"/ShouldReturnTheClientWithoutARequest", func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) {
				e.store, e.types = newStore().(testStore), []string{"automatic", "explicit"}
			})

			e.accept(t, e.request(t, e.rp, redirect(testTailored), nil))

			before := e.f.Requests("")

			client, err := e.resolve(t)
			require.NoError(t, err)
			assert.Equal(t, "explicit", client.(*Client).RegistrationType)
			assert.Equal(t, []string{testTailored}, client.GetRedirectURIs())
			assert.Equal(t, before, e.f.Requests(""))
		})

		t.Run(name+"/ShouldBeUnknownAfterItExpired", func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) {
				e.store, e.config.MaxLifespan = newStore().(testStore), time.Minute
			})

			e.accept(t, e.request(t, e.rp, nil, nil))

			before := e.f.Requests("")

			e.f.SetNow(e.f.Now().Add(time.Minute))

			// The identifier is known as that of a Federation Entity.
			_, err := e.resolve(t)
			requireUnregistered(t, err)

			e.f.SetNow(e.f.Now().Add(24*time.Hour + time.Minute))
			require.NoError(t, e.store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), e.f.Now().Add(-evidenceLifespan)))

			_, err = e.resolve(t)
			requireNotFound(t, err)
			assert.Equal(t, before, e.f.Requests(""))
		})

		t.Run(name+"/ShouldBecomeAutomaticAfterItExpired", func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) {
				e.store, e.types, e.config.MaxLifespan = newStore().(testStore), []string{"automatic", "explicit"}, time.Minute
			})

			e.accept(t, e.request(t, e.rp, redirect(testTailored), nil))

			e.f.SetNow(e.f.Now().Add(time.Minute))

			client, err := e.resolve(t)
			require.NoError(t, err)
			assert.Equal(t, "automatic", client.(*Client).RegistrationType)
			assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
			assert.Equal(t, "automatic", e.record(t, testRP).RegistrationType)
		})
	}
}

// TestExplicitRegistrationClient uses the client of a response at the endpoints of package oauth2.
func TestExplicitRegistrationClient(t *testing.T) {
	for name, newStore := range explicitStores {
		t.Run(name, func(t *testing.T) { testExplicitRegistrationClient(t, newStore) })
	}
}

func testExplicitRegistrationClient(t *testing.T, newStore func() oauth2.Storage) {
	for _, method := range []string{"client_secret_basic", "client_secret_post", "private_key_jwt"} {
		t.Run("ShouldExchangeACodeWith/"+method, func(t *testing.T) {
			e := newExplicitClientEnv(t, newStore(), method)

			secret := e.register(t)

			// The rules of Section 12.1.1 are those of Automatic Registration.
			access, err := e.exchange(t, e.code(t), func(r *http.Request, form url.Values) {
				switch method {
				case "client_secret_basic":
					r.SetBasicAuth(url.QueryEscape(testRP), secret)
				case "client_secret_post":
					form.Set("client_id", testRP)
					form.Set("client_secret", secret)
				case "private_key_jwt":
					maps.Copy(form, e.server.authenticated(t, form, testOP))
				}
			})
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, testRP, access.GetClient().GetID())
			assert.Equal(t, method, oauth2.GetClientAuthenticationMethod(access))

			tokens, err := e.server.server.NewAccessResponse(t.Context(), access)
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.NotEmpty(t, tokens.GetAccessToken())
		})
	}

	t.Run("ShouldRefuseAnotherAuthentication", func(t *testing.T) {
		for _, tc := range []struct {
			name, method string
			authenticate func(t *testing.T, e *explicitClientEnv, secret string, r *http.Request, form url.Values)
		}{
			{"AnotherSecret", "client_secret_basic", func(_ *testing.T, _ *explicitClientEnv, _ string, r *http.Request, _ url.Values) {
				r.SetBasicAuth(url.QueryEscape(testRP), "other")
			}},
			{"TheDigest", "client_secret_basic", func(t *testing.T, e *explicitClientEnv, _ string, r *http.Request, _ url.Values) {
				r.SetBasicAuth(url.QueryEscape(testRP), url.QueryEscape(e.record(t, testRP).ClientSecretDigest))
			}},
			{"AnotherMethod", "client_secret_basic", func(_ *testing.T, _ *explicitClientEnv, secret string, _ *http.Request, form url.Values) {
				form.Set("client_id", testRP)
				form.Set("client_secret", secret)
			}},
			{"NoSecret", "client_secret_post", func(_ *testing.T, _ *explicitClientEnv, _ string, _ *http.Request, form url.Values) {
				form.Set("client_id", testRP)
			}},
			{"HS256WithTheSecret", "client_secret_basic", func(t *testing.T, _ *explicitClientEnv, secret string, _ *http.Request, form url.Values) {
				maps.Copy(form, testSecretAssertion(t, secret))
			}},
			{"HS256WithTheDigest", "client_secret_post", func(t *testing.T, e *explicitClientEnv, _ string, _ *http.Request, form url.Values) {
				maps.Copy(form, testSecretAssertion(t, e.record(t, testRP).ClientSecretDigest))
			}},
			{"HS256WithoutASecret", "private_key_jwt", func(t *testing.T, _ *explicitClientEnv, _ string, _ *http.Request, form url.Values) {
				maps.Copy(form, testSecretAssertion(t, "a-secret-of-thirty-two-characters"))
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newExplicitClientEnv(t, newStore(), tc.method)

				secret := e.register(t)

				_, err := e.exchange(t, e.code(t), func(r *http.Request, form url.Values) { tc.authenticate(t, e, secret, r, form) })
				require.ErrorIs(t, err, oauth2.ErrInvalidClient)
			})
		}
	})

	t.Run("ShouldRefuseTheClientAndItsSecretAfterTheRegistrationExpired", func(t *testing.T) {
		e := newExplicitClientEnv(t, newStore(), "client_secret_basic")

		secret := e.register(t)
		code := e.code(t)

		e.f.SetNow(e.record(t, testRP).ExpiresAt)

		_, err := e.exchange(t, code, func(r *http.Request, _ url.Values) { r.SetBasicAuth(url.QueryEscape(testRP), secret) })
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		_, err = e.authorize()
		require.Error(t, err)
	})

	t.Run("ShouldRefuseTheClientAndItsSecretAfterTheRegistrationExpiredWithoutAutomaticRegistration", func(t *testing.T) {
		e := newExplicitClientEnv(t, newStore(), "client_secret_basic", "explicit")

		secret := e.register(t)
		code := e.code(t)

		basic := func(r *http.Request, _ url.Values) { r.SetBasicAuth(url.QueryEscape(testRP), secret) }

		expires := e.record(t, testRP).ExpiresAt

		e.f.SetNow(expires.Add(-time.Second))

		_, err := e.exchange(t, code, basic)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		e.f.SetNow(expires)

		_, err = e.exchange(t, code, basic)
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		requireUnregistered(t, err)

		_, err = e.authorize()
		requireUnregistered(t, err)
		assert.Equal(t, "explicit", e.record(t, testRP).RegistrationType)

		// Nothing is left which tells that the identifier is that of a Federation Entity.
		e.f.SetNow(expires.Add(48 * time.Hour))
		require.NoError(t, e.store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), e.f.Now().Add(-evidenceLifespan)))
		require.Nil(t, e.record(t, testRP))

		_, err = e.exchange(t, code, basic)
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
	})

	t.Run("ShouldRefuseTheFormerSecretAfterAReplacement", func(t *testing.T) {
		e := newExplicitClientEnv(t, newStore(), "client_secret_basic", "explicit")

		former := e.register(t)
		code := e.code(t)

		e.f.SetNow(e.f.Now().Add(time.Second))

		current := e.register(t)
		require.NotEqual(t, former, current)

		_, err := e.exchange(t, code, func(r *http.Request, _ url.Values) { r.SetBasicAuth(url.QueryEscape(testRP), former) })
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		// A code of before the replacement is one of the same client.
		_, err = e.exchange(t, code, func(r *http.Request, _ url.Values) { r.SetBasicAuth(url.QueryEscape(testRP), current) })
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})

	// The client has no secret once it is automatic, and the rules of Section 12.1.1 apply to it.
	t.Run("ShouldApplyTheRulesOfAutomaticRegistrationOnceTheClientIsAutomatic", func(t *testing.T) {
		e := newExplicitClientEnv(t, newStore(), "client_secret_basic")

		secret := e.register(t)
		code := e.code(t)

		e.server.setMetadata(nil)
		e.f.SetNow(e.record(t, testRP).ExpiresAt)

		_, err := e.exchange(t, code, func(r *http.Request, _ url.Values) { r.SetBasicAuth(url.QueryEscape(testRP), secret) })
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		record := e.record(t, testRP)
		assert.Equal(t, "automatic", record.RegistrationType)
		assert.Empty(t, record.ClientSecretDigest)

		_, err = e.authorize()
		require.ErrorIs(t, err, oauth2.ErrInvalidRequest)

		_, err = e.server.authorize(e.server.object(t, nil, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})
}

// TestExplicitRegistrationErrorBody reads the errors of Section 12.2.4, and the methods which have no response.
func TestExplicitRegistrationErrorBody(t *testing.T) {
	e := newExplicitEnv(t)

	for _, method := range []string{http.MethodOptions, http.MethodHead, http.MethodGet} {
		r := httptest.NewRequestWithContext(t.Context(), method, testOP+"/federation/register", http.NoBody)
		r.Header.Set("Origin", testRP)

		recorder := httptest.NewRecorder()

		e.handler.ServeHTTP(recorder, r)

		assert.Equal(t, http.StatusMethodNotAllowed, recorder.Code)
		assert.Equal(t, http.MethodPost, recorder.Header().Get("Allow"))
		assert.Empty(t, recorder.Header().Get("Access-Control-Allow-Origin"))
	}

	recorder := e.refused(t, "a.b.c", http.StatusBadRequest, "invalid_request")
	assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
}

// send sends the body to the endpoint.
func (e *explicitEnv) send(t *testing.T, contentType, body string) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	return e.sendWith(t.Context(), contentType, body)
}

func (e *explicitEnv) sendWith(ctx context.Context, contentType, body string) (recorder *httptest.ResponseRecorder) {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, testOP+"/federation/register", strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)

	recorder = httptest.NewRecorder()

	e.handler.ServeHTTP(recorder, r)

	return recorder
}

// accept sends the request, which is accepted, and returns the response.
func (e *explicitEnv) accept(t *testing.T, compact string) (response *federation.EntityStatement, recorder *httptest.ResponseRecorder) {
	t.Helper()

	recorder = e.send(t, federation.MediaTypeEntityStatement, compact)

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	return e.parse(t, recorder.Body.String()), recorder
}

func (e *explicitEnv) refused(t *testing.T, compact string, status int, code string) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	recorder = e.send(t, federation.MediaTypeEntityStatement, compact)

	var members map[string]string

	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &members), recorder.Body.String())
	assert.Equal(t, code, members["error"], members["error_description"])
	assert.NotEmpty(t, members["error_description"])
	assert.Len(t, members, 2)
	assert.Equal(t, status, recorder.Code)

	return recorder
}

// parse returns the response after its signature is verified with the published keys of the OP.
func (e *explicitEnv) parse(t *testing.T, compact string) (response *federation.EntityStatement) {
	t.Helper()

	response, err := federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationResponse, e.f.Options())
	require.NoError(t, err)

	keys, err := e.op.Signer().PublicKeys(t.Context())
	require.NoError(t, err)
	require.NoError(t, response.VerifySignature(keys))

	return response
}

// follow processes the response as the Relying Party which sent the request, by the steps of Section 12.2.5. The policy
// changes nothing, as it was applied before.
func (e *explicitEnv) follow(t *testing.T, compact string, response *federation.EntityStatement) {
	t.Helper()

	chain := func(entity *federationtest.Entity, anchor string) (statements []*federation.EntityStatement) {
		resolved, err := federation.ValidateTrustChain(entity.Chain(anchor), []federation.TrustAnchor{e.a.TrustAnchor(), e.b.TrustAnchor()}, e.f.Options())
		require.NoError(t, err)

		return resolved.Statements
	}

	request, err := federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationRequest, e.f.Options())
	require.NoError(t, err)

	// Step 1.
	require.Equal(t, testOP, response.Issuer)
	require.NoError(t, response.VerifySignature(chain(e.op, response.TrustAnchor)[1].JWKS))

	// Step 2.
	require.Equal(t, []string{testRP}, response.Audience)

	// Steps 3 and 4.
	superiors := chain(e.rp, response.TrustAnchor)

	require.Equal(t, []string{superiors[1].Issuer}, response.AuthorityHints)
	require.Contains(t, request.AuthorityHints, superiors[1].Issuer)

	// Step 5.
	require.Equal(t, slices.Sorted(maps.Keys(request.Metadata)), slices.Sorted(maps.Keys(response.Metadata)))

	policy, err := federation.ResolveMetadataPolicy(superiors, e.f.Options())
	require.NoError(t, err)

	applied, err := federation.ApplyMetadataPolicy(response.Metadata, policy, e.f.Options())
	require.NoError(t, err)
	require.Equal(t, response.Metadata, applied)
}

// explicitClientEnv is an authorization server with the registration endpoint. Its federation and its protocol store
// are the same.
type explicitClientEnv struct {
	*explicitEnv

	server *authorizeTestEnv
	method string
}

func newExplicitClientEnv(t *testing.T, store oauth2.Storage, method string, types ...string) (e *explicitClientEnv) {
	t.Helper()

	if len(types) == 0 {
		types = []string{"automatic", "explicit"}
	}

	server := newAuthorizeTestEnv(t, store, func(e *testEnv) {
		e.store, e.types, e.provider.HashCost = store.(testStore), types, 4
		e.provider.EndpointURLs.FederationRegistration = testEndpoint
	})
	server.provider.TokenEndpointHandlers = oauth2.TokenEndpointHandlers{server.provider.AuthorizeEndpointHandlers[0].(oauth2.TokenEndpointHandler)}

	handler, err := NewRegistrationHandler(RegistrationConfig{Resolver: server.resolver, Signer: server.op.Signer(), Clients: server.store, AllowClientSecret: true})
	require.NoError(t, err)

	return &explicitClientEnv{explicitEnv: &explicitEnv{testEnv: server.testEnv, handler: handler}, server: server, method: method}
}

// register registers the RP and returns its client secret, which is empty without one.
func (e *explicitClientEnv) register(t *testing.T) (secret string) {
	t.Helper()

	e.setMetadata(map[string]any{"token_endpoint_auth_method": e.method})

	response, _ := e.accept(t, e.request(t, e.rp, nil, nil))

	secret, _ = response.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_secret"].(string)

	return secret
}

// authorize sends an authorization request without a Request Object.
func (e *explicitClientEnv) authorize() (requester oauth2.AuthorizeRequester, err error) {
	return e.server.send(e.server.server.NewAuthorizeRequest, url.Values{
		"client_id":     {testRP},
		"response_type": {"code"},
		"scope":         {"openid"},
		"redirect_uri":  {testCallback},
		"state":         {"a-state-of-some-length"},
	})
}

func (e *explicitClientEnv) code(t *testing.T) (code string) {
	t.Helper()

	requester, err := e.authorize()
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	requester.GrantScope("openid")

	responder, err := e.server.server.NewAuthorizeResponse(t.Context(), requester, &oauth2.DefaultSession{Subject: "a"})
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	return responder.GetCode()
}

func (e *explicitClientEnv) exchange(t *testing.T, code string, authenticate func(r *http.Request, form url.Values)) (requester oauth2.AccessRequester, err error) {
	t.Helper()

	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testCallback}}

	header := &http.Request{Header: http.Header{}}

	authenticate(header, form)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testOP+"/token", strings.NewReader(form.Encode()))
	r.Header = header.Header
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return e.server.server.NewAccessRequest(r.Context(), r, &oauth2.DefaultSession{})
}

// testSecretAssertion returns a client assertion which is signed with HS256 and the secret.
func testSecretAssertion(t *testing.T, secret string) (form url.Values) {
	t.Helper()

	key, err := jwt.NewClientSecretJWK(t.Context(), []byte(secret), "", string(jose.HS256), "", consts.JSONWebTokenUseSignature)
	require.NoError(t, err)

	assertion, err := jwt.NewWithClaims(jose.HS256, jwt.MapClaims{
		"iss": testRP, "sub": testRP, "aud": testOP, "jti": "assertion", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}).CompactSignedString(key)
	require.NoError(t, err)

	return url.Values{
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
}

// testSigner calls before ahead of each signature and signs with the key when it is not nil.
type testSigner struct {
	federation.Signer

	before     func(ctx context.Context) error
	key        *jose.JSONWebKey
	signatures atomic.Int32
}

func (s *testSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.signatures.Add(1)

	if s.before != nil {
		if err = s.before(ctx); err != nil {
			return nil, err
		}
	}

	if s.key != nil {
		return s.key, nil
	}

	return s.Signer.SigningKey(ctx)
}

func testSigningKey(t *testing.T, id string) (key jose.JSONWebKey) {
	t.Helper()

	signing, err := federationtest.New(t).AddEntity("https://" + id + ".example").Signer().SigningKey(t.Context())
	require.NoError(t, err)

	return *signing
}

type brokenWriter struct {
	header http.Header
}

func (w *brokenWriter) Header() (header http.Header) {
	return w.header
}

func (w *brokenWriter) WriteHeader(int) {}

func (w *brokenWriter) Write([]byte) (n int, err error) {
	return 0, errors.New("the connection is closed")
}

// testParts returns the header and the payload of the JWT.
func testParts(t *testing.T, compact string) (header, payload map[string]any) {
	t.Helper()

	parts := strings.Split(compact, ".")
	require.Len(t, parts, 3)

	for i, members := range []*map[string]any{&header, &payload} {
		data, err := base64.RawURLEncoding.DecodeString(parts[i])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(data, members))
	}

	return header, payload
}

// testClaim returns the Claim as the JWT has it.
func testClaim(t *testing.T, compact, name string) (raw string) {
	t.Helper()

	data, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[1])
	require.NoError(t, err)

	var claims map[string]json.RawMessage

	require.NoError(t, json.Unmarshal(data, &claims))

	return string(claims[name])
}
