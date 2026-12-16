// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/federationclient"
)

const (
	testRegistrationHost     = "register.example"
	testRegistrationEndpoint = "https://register.example/federation"
	testAssignedID           = "m3GyHw"
	testSecret               = "cb44eed577f3b5edf3e08362d47a0dc44630b3dc6ea99f7a79205"
	testAccessToken          = "this-is-the-registration-access-token"
)

func TestRegisterRequest(t *testing.T) {
	t.Run("ShouldSendEntityConfiguration", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		marks := []federation.TrustMarkEntry{e.mark(t)}
		metadata := map[string]any{"redirect_uris": []string{testClientID + "/callback"}, "client_registration_types": []string{"automatic"}}

		_, err := client.Register(t.Context(), provider, federationclient.RegistrationRequest{Metadata: metadata, AuthorityHints: []string{testIntermediateID}, TrustMarks: marks})
		require.NoError(t, err)

		sent := e.sent(t, 1)[0]

		assert.Equal(t, http.MethodPost, sent.method)
		assert.Equal(t, "/federation", sent.path)
		assert.Equal(t, "application/entity-statement+jwt", sent.contentType)
		assert.Equal(t, "application/explicit-registration-response+jwt", sent.accept)

		assert.Equal(t, testClientID, sent.statement.Issuer)
		assert.Equal(t, testClientID, sent.statement.Subject)
		assert.Equal(t, []string{testProviderID}, sent.statement.Audience)
		assert.Equal(t, []string{testIntermediateID}, sent.statement.AuthorityHints)
		assert.Equal(t, marks, sent.statement.TrustMarks)
		assert.Equal(t, e.f.Now().Unix(), sent.statement.IssuedAt)
		assert.Equal(t, provider.ExpiresAt.Unix(), sent.statement.ExpiresAt)

		assert.Equal(t, federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {
			"redirect_uris":              []any{testClientID + "/callback"},
			"client_registration_types":  []any{"explicit"},
			"token_endpoint_auth_method": "private_key_jwt",
		}}, sent.statement.Metadata)

		keys, err := e.f.Entity(testClientID).Signer().PublicKeys(t.Context())
		require.NoError(t, err)
		require.NoError(t, sent.statement.VerifySignature(keys))
		assert.Equal(t, keys.Keys[0].KeyID, sent.statement.JWKS.Keys[0].KeyID)

		assert.Equal(t, e.f.Entity(testClientID).Chain(testAnchorID), sent.statement.TrustChainHeader())
		assert.Empty(t, sent.statement.PeerTrustChainHeader())

		// What the caller gave is not changed.
		assert.Equal(t, map[string]any{"redirect_uris": []string{testClientID + "/callback"}, "client_registration_types": []string{"automatic"}}, metadata)
	})

	t.Run("ShouldSendPeerTrustChain", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.PeerTrustChain = true

		_, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		sent := e.sent(t, 1)[0]

		assert.Equal(t, provider.TrustChain, sent.statement.PeerTrustChainHeader())
		assert.NotEmpty(t, sent.statement.TrustChainHeader())
	})

	t.Run("ShouldKeepAuthenticationMethod", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.Metadata["token_endpoint_auth_method"] = "client_secret_basic"

		_, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		assert.Equal(t, "client_secret_basic", e.sent(t, 1)[0].statement.Metadata[federation.EntityTypeOpenIDRelyingParty]["token_endpoint_auth_method"])
	})

	t.Run("ShouldNotExpireLaterThanADay", func(t *testing.T) {
		e := newTestRegistrar(t)

		for _, id := range []string{testProviderID, testIntermediateID, testAnchorID} {
			e.f.Entity(id).SetLifetime(72 * time.Hour)
		}

		client, provider := e.resolved(t)
		require.Equal(t, e.f.Now().Add(72*time.Hour), provider.ExpiresAt)

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		assert.Equal(t, e.f.Now().Add(24*time.Hour).Unix(), e.sent(t, 1)[0].statement.ExpiresAt)
	})

	t.Run("ShouldSendTrustChainThroughTheAuthorityHintOfTheRequest", func(t *testing.T) {
		e := newTestRegistrar(t)

		const (
			id   = "https://in.example"
			host = "in.example"
		)

		e.f.AddEntity(id, testAnchorID)
		e.f.Handle(host, e.superior(t, id, testClientID))
		e.f.Entity(testClientID).SetAuthorityHints(testIntermediateID, id)

		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.AuthorityHints = []string{id}

		_, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		chain := e.sent(t, 1)[0].statement.TrustChainHeader()
		require.Len(t, chain, 4)

		superior, err := federation.ParseEntityStatement(chain[1], federation.KindEntityStatement, e.f.Options())
		require.NoError(t, err)
		assert.Equal(t, id, superior.Issuer)
	})

	t.Run("ShouldSendWithoutTrustChainWhenTheEntityConfigurationCanNotBeHad", func(t *testing.T) {
		errs := make(chan error, 4)

		e := newTestRegistrar(t)
		e.onError = func(_ context.Context, err error) { errs <- err }
		client, provider := e.resolved(t)

		e.f.Fail("rp.example", http.StatusServiceUnavailable)

		request := testRegistrationRequest()
		request.PeerTrustChain = true

		_, err := client.Register(t.Context(), provider, request)
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		e.sent(t, 0)

		request.PeerTrustChain = false

		_, err = client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		assert.Empty(t, e.sent(t, 1)[0].statement.TrustChainHeader())
		assert.ErrorContains(t, testReceived(t, errs), "no Trust Chain of the Relying Party")
	})

	t.Run("ShouldUseEntityConfigurationOfTheRequest", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.EntityConfiguration = e.f.Entity(testClientID).Configuration()

		e.f.Fail("rp.example", http.StatusServiceUnavailable)

		_, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		assert.Equal(t, request.EntityConfiguration, e.sent(t, 1)[0].statement.TrustChainHeader()[0])
	})

	// The clock skew permits the Relying Party to validate it, and does not make a provider accept it.
	t.Run("ShouldNotSendExpiredEntityConfiguration", func(t *testing.T) {
		errs := make(chan error, 4)

		e := newTestRegistrar(t)
		e.skew = time.Minute
		e.onError = func(_ context.Context, err error) { errs <- err }
		e.f.Entity(testClientID).SetLifetime(time.Minute)

		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.EntityConfiguration = e.f.Entity(testClientID).Configuration()

		e.f.SetNow(e.f.Now().Add(90 * time.Second))

		_, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		assert.Empty(t, e.sent(t, 1)[0].statement.TrustChainHeader())
		assert.ErrorContains(t, testReceived(t, errs), "is expired")
	})

	t.Run("ShouldNotSendEntityConfigurationOfAnotherEntity", func(t *testing.T) {
		errs := make(chan error, 4)

		e := newTestRegistrar(t)
		e.onError = func(_ context.Context, err error) { errs <- err }
		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.EntityConfiguration = e.f.Entity(testProviderID).Configuration()

		_, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)

		assert.Empty(t, e.sent(t, 1)[0].statement.TrustChainHeader())
		require.ErrorIs(t, testReceived(t, errs), federation.ErrInvalidTrustChain)
	})
}

func TestRegisterRequestRefused(t *testing.T) {
	metadata := func(name string, value any) func(e *testRegistrar, request *federationclient.RegistrationRequest) {
		return func(_ *testRegistrar, request *federationclient.RegistrationRequest) { request.Metadata[name] = value }
	}

	provider := func(name string, value any) func(e *testRegistrar, request *federationclient.RegistrationRequest) {
		return func(e *testRegistrar, _ *federationclient.RegistrationRequest) {
			changed := testRegistrarMetadata()

			if changed[name] = value; value == nil {
				delete(changed, name)
			}

			e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: changed})
		}
	}

	hints := func(ids ...string) func(e *testRegistrar, request *federationclient.RegistrationRequest) {
		return func(_ *testRegistrar, request *federationclient.RegistrationRequest) { request.AuthorityHints = ids }
	}

	testCases := []struct {
		name   string
		change func(e *testRegistrar, request *federationclient.RegistrationRequest)
		target error
		text   string
	}{
		{"ShouldRefuseProviderWithoutExplicit", provider("client_registration_types_supported", []string{"automatic"}), federation.ErrServerError, "explicit"},
		{"ShouldRefuseProviderWithoutTypes", provider("client_registration_types_supported", nil), federation.ErrServerError, "explicit"},
		{"ShouldRefuseProviderWithTypesWhichAreNoArray", provider("client_registration_types_supported", "explicit"), federation.ErrInvalidMetadata, "client_registration_types_supported"},
		{"ShouldRefuseProviderWithoutEndpoint", provider("federation_registration_endpoint", nil), federation.ErrInvalidMetadata, "federation_registration_endpoint"},
		{"ShouldRefuseEndpointWithHTTP", provider("federation_registration_endpoint", "http://register.example/federation"), federation.ErrInvalidMetadata, "federation_registration_endpoint"},
		{"ShouldRefuseEndpointWithUserinfo", provider("federation_registration_endpoint", "https://a:b@register.example/federation"), federation.ErrInvalidMetadata, "federation_registration_endpoint"},
		{"ShouldRefuseEndpointWithFragment", provider("federation_registration_endpoint", testRegistrationEndpoint+"#a"), federation.ErrInvalidMetadata, "federation_registration_endpoint"},
		{"ShouldRefuseNoAuthorityHints", hints(), federation.ErrServerError, "AuthorityHints"},
		{"ShouldRefuseAuthorityHintToAnotherTrustAnchor", hints(testOtherAnchorID), federation.ErrInvalidTrustChain, testAnchorID},
		{"ShouldRefuseAuthorityHintWhichIsNotASuperior", hints(testProviderID), federation.ErrInvalidTrustChain, testAnchorID},
		// 1.0 Section 12.2.1 step 2: each hint MUST lead to at least one of the Trust Anchors.
		{"ShouldRefuseOneOfTwoAuthorityHints", hints(testIntermediateID, testOtherAnchorID), federation.ErrInvalidTrustChain, testOtherAnchorID},
		{"ShouldRefuseClientID", metadata("client_id", testClientID), federation.ErrServerError, "client_id"},
		{"ShouldRefuseClientSecret", metadata("client_secret", "a"), federation.ErrServerError, "client_secret"},
		{"ShouldRefuseRegistrationAccessToken", metadata("Registration_Access_Token", "a"), federation.ErrServerError, "Registration_Access_Token"},
		{"ShouldRefuseAliasOfRegistrationTypes", metadata("Client_Registration_Types", []string{"automatic"}), federation.ErrServerError, "Client_Registration_Types"},
		{"ShouldRefuseAliasOfAuthenticationMethod", metadata("Token_Endpoint_Auth_Method", "none"), federation.ErrServerError, "Token_Endpoint_Auth_Method"},
		{"ShouldRefuseNullValue", metadata("client_name", nil), federation.ErrServerError, "metadata"},
		{"ShouldRefuseValueWhichIsNotJSON", metadata("client_name", make(chan int)), federation.ErrServerError, "encoded"},
		{"ShouldRefusePrivateKey", func(e *testRegistrar, request *federationclient.RegistrationRequest) {
			request.Metadata["jwks"] = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: e.key, KeyID: "a"}}}
		}, federation.ErrServerError, "private"},
		{"ShouldRefuseSymmetricKey", metadata("jwks", map[string]any{"keys": []any{map[string]any{"kty": "oct", "k": "AAAA"}}}), federation.ErrServerError, "symmetric"},
		{"ShouldRefuseEntityTypeWhichIsNotAllowed", func(e *testRegistrar, _ *federationclient.RegistrationRequest) {
			e.f.Entity(testIntermediateID).SetConstraintsFor(testClientID, &federation.Constraints{AllowedEntityTypes: &[]string{"openid_provider"}})
		}, federation.ErrInvalidMetadata, "openid_relying_party"},
		{"ShouldRefuseMetadataWhichAPolicyRefuses", func(e *testRegistrar, _ *federationclient.RegistrationRequest) {
			e.policy("token_endpoint_auth_method", `{"one_of":["self_signed_tls_client_auth"]}`)
		}, federation.ErrInvalidMetadata, "token_endpoint_auth_method"},
		{"ShouldRefuseUnreadableStorage", func(e *testRegistrar, _ *federationclient.RegistrationRequest) {
			e.storage.getRegistration = func(_ context.Context, _ string) (*federationclient.Registration, error) { return nil, errTest }
		}, errTest, "storage"},
		{"ShouldRefuseStorageWithoutResult", func(e *testRegistrar, _ *federationclient.RegistrationRequest) {
			e.storage.getRegistration = func(_ context.Context, _ string) (*federationclient.Registration, error) { return nil, nil }
		}, federation.ErrServerError, "storage"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRegistrar(t)
			request := testRegistrationRequest()

			tc.change(e, &request)

			client, provider := e.resolved(t)

			registration, err := client.Register(t.Context(), provider, request)

			require.ErrorIs(t, err, tc.target)
			assert.ErrorContains(t, err, tc.text)
			assert.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
			assert.Nil(t, registration)
			e.sent(t, 0)
		})
	}

	t.Run("ShouldRefuseExpiredOrAbsentProvider", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		_, err := client.Register(t.Context(), nil, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrServerError)

		e.f.SetNow(provider.ExpiresAt)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		_, err = (&federationclient.Client{}).Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrServerError)

		e.sent(t, 0)
	})

	// A policy which changed is applied although the StatementCache still has the former one.
	t.Run("ShouldNotReadStatementCache", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.cache = federation.NewMemoryStatementCache()

		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.policy("client_name", `{"one_of":["other"]}`)
		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = client.Register(t.Context(), provider, testReplacing(first))
		require.ErrorIs(t, err, federation.ErrInvalidMetadata)
		e.sent(t, 1)
	})

	t.Run("ShouldRefuseProviderWhichExpiresMeanwhile", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.f.Entity(testProviderID).SetLifetime(time.Minute)

		_, provider := e.resolved(t)

		config := e.config()

		signer := &testClockSigner{Signer: config.Signer}
		signer.during = func(call int64) {
			if call == 2 {
				e.f.SetNow(provider.ExpiresAt)
			}
		}

		config.Signer = signer

		client, err := federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		e.sent(t, 0)
	})

	// 1.0 Section 12.2.1: a superior which is down for a moment says nothing about the authority hint.
	t.Run("ShouldRefuseAuthorityHintWhoseSuperiorIsDown", func(t *testing.T) {
		e := newTestRegistrar(t)

		const id = "https://in.example"

		e.f.AddEntity(id, testAnchorID)
		e.f.Fail("in.example", http.StatusServiceUnavailable)

		client, provider := e.resolved(t)

		request := testRegistrationRequest()
		request.AuthorityHints = []string{testIntermediateID, id}

		_, err := client.Register(t.Context(), provider, request)
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		require.NotErrorIs(t, err, federation.ErrInvalidTrustChain)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		assert.ErrorContains(t, err, id)
		assert.ErrorContains(t, err, "could not be fetched at this time")
		e.sent(t, 0)
	})

	t.Run("ShouldLimitTimeOfSigner", func(t *testing.T) {
		e := newTestRegistrar(t)
		_, provider := e.resolved(t)

		signer := &testDeadlineSigner{Signer: e.config().Signer}

		config := e.config()
		config.Signer = signer

		client, err := federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		_, err = client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{})
		require.NoError(t, err)

		assert.Positive(t, signer.calls.Load())
		assert.Zero(t, signer.unlimited.Load())
	})

	t.Run("ShouldReturnErrorOfSigner", func(t *testing.T) {
		e := newTestRegistrar(t)
		_, provider := e.resolved(t)

		config := e.config()
		config.Signer = testFailingSigner{errTest}

		client, err := federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, errTest)
		e.sent(t, 0)
	})
}

func TestRegisterResponse(t *testing.T) {
	t.Run("ShouldReturnAndStoreRegistration", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		e.answer.claims = func(claims map[string]any) {
			maps.Copy(testParty(claims), map[string]any{
				"client_secret":             testSecret,
				"client_secret_expires_at":  0,
				"client_id_issued_at":       e.f.Now().Unix(),
				"registration_access_token": testAccessToken,
			})
		}

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		assert.Equal(t, testProviderID, registration.Provider)
		assert.Equal(t, testAnchorID, registration.TrustAnchor)
		assert.Equal(t, testAssignedID, registration.ClientID)
		assert.Equal(t, testSecret, registration.ClientSecret)
		assert.Equal(t, testAccessToken, registration.RegistrationAccessToken)
		assert.Equal(t, provider.TrustChain, registration.TrustChain)
		assert.Equal(t, e.f.Now().Add(30*time.Minute), registration.ExpiresAt)
		assert.Equal(t, testAssignedID, registration.Metadata["client_id"])
		assert.Equal(t, "rp", registration.Metadata["client_name"])
		assert.NotContains(t, registration.Metadata, "client_secret")
		assert.NotContains(t, registration.Metadata, "registration_access_token")

		stored, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, registration, stored)
	})

	expiry := []struct {
		name   string
		claims func(e *testRegistrar, claims map[string]any)
		want   time.Duration
	}{
		{"ShouldExpireWithProvider", func(e *testRegistrar, claims map[string]any) { claims["exp"] = e.f.Now().Add(100 * time.Hour).Unix() }, federationtest.DefaultLifetime},
		{"ShouldExpireWithResponse", func(e *testRegistrar, claims map[string]any) { claims["exp"] = e.f.Now().Add(time.Minute).Unix() }, time.Minute},
		{"ShouldExpireWithClientSecret", func(e *testRegistrar, claims map[string]any) {
			maps.Copy(testParty(claims), map[string]any{"client_secret": testSecret, "client_secret_expires_at": e.f.Now().Add(time.Minute).Unix()})
		}, time.Minute},
	}

	for _, tc := range expiry {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRegistrar(t)
			client, provider := e.resolved(t)

			e.answer.claims = func(claims map[string]any) { tc.claims(e, claims) }

			registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
			require.NoError(t, err)
			assert.Equal(t, e.f.Now().Add(tc.want), registration.ExpiresAt)
		})
	}

	claim := func(name string, value any) func(e *testRegistrar) {
		return func(e *testRegistrar) { e.answer.claims = func(claims map[string]any) { claims[name] = value } }
	}

	party := func(name string, value any) func(e *testRegistrar) {
		return func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) {
				if testParty(claims)[name] = value; value == nil {
					delete(testParty(claims), name)
				}
			}
		}
	}

	testCases := []struct {
		name   string
		change func(e *testRegistrar)
		target error
		text   string
	}{
		// 1.0 Section 12.2.5 step 1.
		{"ShouldRefuseTypeOfEntityStatement", func(e *testRegistrar) { e.answer.typ = "entity-statement+jwt" }, federation.ErrInvalidTrustChain, "typ"},
		{"ShouldRefuseKeyWhichTheSuperiorDidNotPublish", func(e *testRegistrar) { e.answer.signer = e.f.Entity(testClientID).Signer() }, federation.ErrInvalidTrustChain, "signed with a key"},
		{"ShouldRefuseAnotherIssuer", claim("iss", testEvilID), federation.ErrInvalidTrustChain, "'iss'"},
		{"ShouldRefuseExpiredResponse", func(e *testRegistrar) { claim("exp", e.f.Now().Unix())(e) }, federation.ErrInvalidTrustChain, "'exp'"},
		{"ShouldRefuseResponseOfTheFuture", func(e *testRegistrar) { claim("iat", e.f.Now().Add(time.Minute).Unix())(e) }, federation.ErrInvalidTrustChain, "'iat'"},
		{"ShouldRefuseCriticalClaimWhichIsNotKnown", func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) { claims["crit"], claims["other"] = []string{"other"}, true }
		}, federation.ErrInvalidTrustChain, "crit"},
		{"ShouldRefuseResponseWhichIsNotAJWT", func(e *testRegistrar) {
			e.answer.handler = testAnswer(http.StatusOK, federation.MediaTypeExplicitRegistrationResponse, "{}")
		}, federation.ErrInvalidTrustChain, "JWT"},
		// 1.0 Section 12.2.5 step 2.
		{"ShouldRefuseAnotherAudience", func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) { claims["aud"], claims["sub"] = testEvilID, testEvilID }
		}, federation.ErrInvalidTrustChain, "'aud'"},
		{"ShouldRefuseAudienceWhichIsNotTheSubject", claim("sub", testEvilID), federation.ErrInvalidTrustChain, "'aud'"},
		// 1.0 Section 12.2.5 step 3.
		{"ShouldRefuseTrustAnchorWhichIsNotTrusted", claim("trust_anchor", testEvilID), federation.ErrInvalidTrustAnchor, "'trust_anchor'"},
		{"ShouldRefuseTrustAnchorWhichIsNotThatOfTheRequest", claim("trust_anchor", testOtherAnchorID), federation.ErrInvalidTrustAnchor, "Trust Chain of the request"},
		// 1.0 Section 12.2.5 step 4.
		{"ShouldRefuseAuthorityHintWhichWasNotRequested", claim("authority_hints", []string{testOtherAnchorID}), federation.ErrInvalidTrustChain, "'authority_hints'"},
		{"ShouldRefuseTrustAnchorToWhichNoAuthorityHintLeads", func(e *testRegistrar) {
			e.f.Fail("rp.example", http.StatusServiceUnavailable)
			claim("trust_anchor", testOtherAnchorID)(e)
		}, federation.ErrInvalidTrustChain, "lead to the Trust Anchor"},
		// 1.0 Section 12.2.5 step 5.
		{"ShouldRefuseAnotherEntityType", func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) {
				claims["metadata"].(map[string]any)["federation_entity"] = map[string]any{"organization_name": "a"}
			}
		}, federation.ErrInvalidMetadata, "Entity Types"},
		{"ShouldRefuseNoClientID", party("client_id", nil), federation.ErrInvalidMetadata, "'client_id'"},
		{"ShouldRefuseEmptyClientID", party("client_id", ""), federation.ErrInvalidMetadata, "'client_id'"},
		{"ShouldRefuseClientIDWhichIsANumber", party("client_id", 1), federation.ErrInvalidMetadata, "'client_id'"},
		{"ShouldRefuseClientIDWithAControlCharacter", party("client_id", "a\nb"), federation.ErrInvalidMetadata, "'client_id'"},
		{"ShouldRefuseClientSecretWhichIsANumber", party("client_secret", 1), federation.ErrInvalidMetadata, "'client_secret'"},
		{"ShouldRefuseClientSecretExpiryWhichIsAString", func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) {
				maps.Copy(testParty(claims), map[string]any{"client_secret": testSecret, "client_secret_expires_at": "soon"})
			}
		}, federation.ErrInvalidMetadata, "'client_secret_expires_at'"},
		{"ShouldRefuseExpiredClientSecret", func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) {
				maps.Copy(testParty(claims), map[string]any{"client_secret": testSecret, "client_secret_expires_at": e.f.Now().Unix()})
			}
		}, federation.ErrInvalidTrustChain, "expired"},
		{"ShouldNotReadClientIDOfAnotherPlace", func(e *testRegistrar) {
			e.answer.claims = func(claims map[string]any) {
				delete(testParty(claims), "client_id")

				claims["client_id"] = testAssignedID
			}
		}, federation.ErrInvalidMetadata, "'client_id'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRegistrar(t)
			client, provider := e.resolved(t)

			tc.change(e)

			registration, err := client.Register(t.Context(), provider, testRegistrationRequest())

			require.ErrorIs(t, err, tc.target)
			assert.ErrorContains(t, err, tc.text)
			require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)
			assert.Nil(t, registration)
			assert.Zero(t, e.storage.registrations.Load())
			e.sent(t, 1)

			_, err = client.Registration(t.Context(), provider)
			require.ErrorIs(t, err, federationclient.ErrNotRegistered)
		})
	}

	t.Run("ShouldRefuseTrustAnchorWhichIsNotTrustedWithoutTrustChain", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		e.f.Fail("rp.example", http.StatusServiceUnavailable)
		claim("trust_anchor", testEvilID)(e)

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustAnchor)
		assert.ErrorContains(t, err, "not a Trust Anchor of the Relying Party")
	})

	// The Relying Party resolved the provider with a Trust Chain whose superior published the former key alone.
	t.Run("ShouldRefuseKeyOfTheEntityConfigurationAlone", func(t *testing.T) {
		e := newTestRegistrar(t)

		op := e.f.Entity(testProviderID)
		former, configuration, statement := op.Signer(), op.Configuration(), e.f.Entity(testIntermediateID).SubordinateStatement(testProviderID)

		op.AddKey()

		keys, err := op.Signer().PublicKeys(t.Context())
		require.NoError(t, err)
		require.Len(t, keys.Keys, 2)

		claims := testClaims(t, configuration)
		claims["jwks"] = keys

		both, err := federation.Sign(t.Context(), former, federation.TypeEntityStatement, claims, nil)
		require.NoError(t, err)

		intermediate := e.f.Entity(testIntermediateID)
		intermediate.SetFetchEndpoint(testIntermediateID + "/fetch")

		published, party := intermediate.Configuration(), intermediate.SubordinateStatement(testClientID)

		e.f.Handle("op.example", testHandler(both))
		e.f.Handle("im.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path != "/fetch":
				testHandler(published).ServeHTTP(rw, r)
			case r.URL.Query().Get("sub") == testProviderID:
				testHandler(statement).ServeHTTP(rw, r)
			default:
				testHandler(party).ServeHTTP(rw, r)
			}
		}))

		client, provider := e.resolved(t)

		op.SignWithNewKey()

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "signed with a key")

		e.f.SetNow(e.f.Now().Add(time.Second))

		e.answer.signer = former

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
	})

	// Both authority hints lead to the Trust Anchor of the request, and one of them to that of the response.
	t.Run("ShouldRefuseAuthorityHintWhichDoesNotLeadToTheTrustAnchorOfTheResponse", func(t *testing.T) {
		e := newTestRegistrar(t)

		const id = "https://in.example"

		e.f.AddEntity(id, testAnchorID)
		e.f.Handle("in.example", e.superior(t, id, testClientID))
		e.f.Entity(testIntermediateID).SetAuthorityHints(testAnchorID, testOtherAnchorID)
		e.f.Handle("tb.example", e.superior(t, testOtherAnchorID, testIntermediateID))

		client, provider := e.resolved(t)

		e.f.Fail("rp.example", http.StatusServiceUnavailable)

		request := testRegistrationRequest()
		request.AuthorityHints = []string{testIntermediateID, id}

		hint := id

		e.answer.claims = func(claims map[string]any) {
			claims["trust_anchor"], claims["authority_hints"] = testOtherAnchorID, []string{hint}
		}

		_, err := client.Register(t.Context(), provider, request)
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "lead to the Trust Anchor of the response")

		e.f.SetNow(e.f.Now().Add(time.Second))

		hint = testIntermediateID

		_, err = client.Register(t.Context(), provider, request)
		require.NoError(t, err)
	})

	// Without a Trust Chain in the request the provider is free to select another Trust Anchor.
	t.Run("ShouldAcceptAnotherTrustAnchorWithoutTrustChain", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.f.Entity(testIntermediateID).SetAuthorityHints(testAnchorID, testOtherAnchorID)

		client, provider := e.resolved(t)

		e.f.Fail("rp.example", http.StatusServiceUnavailable)
		e.f.Handle("tb.example", e.superior(t, testOtherAnchorID, testIntermediateID))
		claim("trust_anchor", testOtherAnchorID)(e)

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.Equal(t, testOtherAnchorID, registration.TrustAnchor)
		assert.Equal(t, provider.TrustChain, registration.TrustChain)

		stored, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, registration, stored)
	})

	// The response of a provider which is a Trust Anchor is signed with a key which is configured.
	t.Run("ShouldAcceptProviderWhichIsTheTrustAnchor", func(t *testing.T) {
		e := newTestRegistrar(t)

		e.f.Entity(testAnchorID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {
			"issuer":                              testAnchorID,
			"client_registration_types_supported": []string{"explicit"},
			"federation_registration_endpoint":    testRegistrationEndpoint,
		}})

		client := e.client(t)

		provider, err := client.Provider(t.Context(), testAnchorID)
		require.NoError(t, err)
		require.Len(t, provider.TrustChain, 1)

		claim("iss", testAnchorID)(e)
		e.answer.signer = e.f.Entity(testAnchorID).Signer()

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.Equal(t, testAnchorID, registration.Provider)

		e.answer.signer = e.f.Entity(testProviderID).Signer()

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = client.Register(t.Context(), provider, testReplacing(registration))
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseKeyWhichTheTrustAnchorPublishesAndIsNotConfigured", func(t *testing.T) {
		e := newTestRegistrar(t)

		anchor := e.f.Entity(testAnchorID)

		anchor.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {
			"issuer":                              testAnchorID,
			"client_registration_types_supported": []string{"explicit"},
			"federation_registration_endpoint":    testRegistrationEndpoint,
		}})

		client := e.client(t)

		anchor.AddKey()

		added := federationtest.New(t).AddEntity(testAnchorID)

		added.AddKey()
		added.SignWithNewKey()

		provider, err := client.Provider(t.Context(), testAnchorID)
		require.NoError(t, err)
		require.Len(t, provider.TrustChain, 1)

		claim("iss", testAnchorID)(e)
		e.answer.signer = added.Signer()

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())

		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.Nil(t, registration)
		assert.Len(t, e.sent(t, 1), 1)
	})
}

func TestRegisterPolicy(t *testing.T) {
	testCases := []struct {
		name, parameter, policy string
		requested, registered   any
		refused                 bool
	}{
		{"ShouldAcceptValue", "a", `{"value":"x"}`, "x", "x", false},
		{"ShouldRefuseAnotherValue", "a", `{"value":"x"}`, "x", "y", true},
		{"ShouldAcceptOneOf", "a", `{"one_of":["x","y"]}`, "x", "y", false},
		{"ShouldRefuseAnotherThanOneOf", "a", `{"one_of":["x","y"]}`, "x", "z", true},
		{"ShouldRefuseAddedValue", "a", `{"subset_of":["x","y"]}`, []string{"x"}, []string{"x", "z"}, true},
		{"ShouldAcceptPermittedValue", "a", `{"subset_of":["x","y"]}`, []string{"x"}, []string{"y"}, false},
		{"ShouldAcceptDroppedScope", "scope", `{"superset_of":["openid","email"]}`, "openid email", "openid", false},
		{"ShouldAcceptOtherOrder", "a", `{"value":["x","y"]}`, []string{"x"}, []string{"y", "x"}, false},
		{"ShouldAcceptDroppedSupersetValue", "a", `{"superset_of":["x","y"]}`, []string{"x", "y"}, []string{"x"}, false},
		{"ShouldAcceptDroppedAddedValue", "a", `{"add":["y"]}`, []string{"x"}, []string{"x"}, false},
		{"ShouldRefuseReplacedSupersetValue", "a", `{"superset_of":["x"]}`, []string{"x"}, []string{"z"}, true},
		{"ShouldAcceptUnknownEssential", "a", `{"essential":true}`, "x", nil, false},
		{"ShouldAcceptDroppedParameter", "a", `{"default":"y","one_of":["x","y"]}`, "x", nil, false},
		{"ShouldAcceptScopeOfThePolicy", "scope", `{"subset_of":["openid","email"]}`, "openid profile email", "email openid", false},
		{"ShouldRefuseScopeOutsideThePolicy", "scope", `{"subset_of":["openid","email"]}`, "openid", "openid profile", true},
		// 1.0 Section 12.2.3: the OP SHOULD include metadata parameters that have a default value.
		{"ShouldAcceptStatedDefault", "id_token_signed_response_alg", `{"one_of":["ES256"]}`, nil, "RS256", false},
		{"ShouldAcceptStatedDefaultArray", "grant_types", `{"superset_of":["refresh_token"]}`, nil, []string{"authorization_code"}, false},
		{"ShouldRefuseValueWhichIsNoDefault", "id_token_signed_response_alg", `{"one_of":["ES256"]}`, nil, "none", true},
		{"ShouldRefuseDefaultInPlaceOfTheRequestedValue", "id_token_signed_response_alg", `{"one_of":["ES256"]}`, "ES256", "RS256", true},
		{"ShouldRefuseAnotherAuthenticationMethod", "token_endpoint_auth_method", `{"one_of":["private_key_jwt"]}`, nil, "client_secret_basic", true},
		{"ShouldNotApplyPolicyToAssignedParameters", "client_id", `{"value":"x"}`, nil, testAssignedID, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRegistrar(t)
			e.policy(tc.parameter, tc.policy)

			client, provider := e.resolved(t)
			request := testRegistrationRequest()

			if tc.requested != nil {
				request.Metadata[tc.parameter] = tc.requested
			}

			e.answer.claims = func(claims map[string]any) {
				if testParty(claims)[tc.parameter] = tc.registered; tc.registered == nil {
					delete(testParty(claims), tc.parameter)
				}
			}

			registration, err := client.Register(t.Context(), provider, request)

			if !tc.refused {
				require.NoError(t, err)
				assert.NotNil(t, registration)

				return
			}

			require.ErrorIs(t, err, federation.ErrInvalidMetadata)
			require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)
			assert.ErrorContains(t, err, "'"+tc.parameter+"'")
			assert.Zero(t, e.storage.registrations.Load())
		})
	}
}

func TestRegisterExchange(t *testing.T) {
	refusal := func(code string) (body string) {
		return `{"error":"` + code + `","error_description":"a \"reason\" \u0007"}`
	}

	testCases := []struct {
		name    string
		handler http.HandlerFunc
		target  error
		may     bool
		status  int
		code    string
		text    string
	}{
		{"ShouldReturnInvalidClientMetadata", testAnswer(400, "application/json", refusal("invalid_client_metadata")), federation.ErrInvalidMetadata, false, 400, "invalid_client_metadata", ""},
		{"ShouldReturnInvalidRedirectURI", testAnswer(400, "application/json; charset=utf-8", refusal("invalid_redirect_uri")), federation.ErrInvalidMetadata, false, 400, "invalid_redirect_uri", ""},
		{"ShouldReturnInvalidMetadata", testAnswer(400, "application/json", refusal("invalid_metadata")), federation.ErrInvalidMetadata, false, 400, "invalid_metadata", ""},
		{"ShouldReturnInvalidTrustChain", testAnswer(400, "application/json", refusal("invalid_trust_chain")), federation.ErrInvalidTrustChain, false, 400, "invalid_trust_chain", ""},
		{"ShouldReturnInvalidTrustAnchor", testAnswer(404, "application/json", refusal("invalid_trust_anchor")), federation.ErrInvalidTrustAnchor, false, 404, "invalid_trust_anchor", ""},
		{"ShouldReturnInvalidClientWithBadRequest", testAnswer(400, "application/json", refusal("invalid_client")), federation.ErrTemporarilyUnavailable, false, 400, "invalid_client", ""},
		{"ShouldReturnInvalidClientWithUnauthorized", testAnswer(401, "application/json", refusal("invalid_client")), federation.ErrTemporarilyUnavailable, false, 401, "invalid_client", ""},
		{"ShouldReturnAnotherRefusal", testAnswer(400, "application/json", refusal("invalid_request")), federation.ErrTemporarilyUnavailable, false, 400, "invalid_request", ""},
		{"ShouldNotReturnErrorWithAnotherContentType", testAnswer(400, "text/html", refusal("invalid_request")), federation.ErrTemporarilyUnavailable, false, 400, "", ""},
		{"ShouldNotReturnLargeError", testAnswer(400, "application/json", `{"error":"invalid_request","a":"`+strings.Repeat("a", 10)+`"}`+strings.Repeat(" ", 5000)), federation.ErrTemporarilyUnavailable, false, 400, "", ""},
		{"ShouldNotReturnErrorCodeWithAControlCharacter", testAnswer(400, "application/json", `{"error":"a\nb"}`), federation.ErrTemporarilyUnavailable, false, 400, "", ""},
		{"ShouldNotKnowWhetherServerErrorRegistered", testAnswer(500, "application/json", refusal("server_error")), federation.ErrTemporarilyUnavailable, true, 500, "server_error", ""},
		{"ShouldNotFollowCodeOfServerError", testAnswer(500, "application/json", refusal("invalid_metadata")), federation.ErrTemporarilyUnavailable, true, 500, "invalid_metadata", ""},
		{"ShouldRefuseAnotherSuccess", testAnswer(201, federation.MediaTypeExplicitRegistrationResponse, "a"), federation.ErrTemporarilyUnavailable, true, 201, "", ""},
		{"ShouldNotFollowRedirect", func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://register.example/other", http.StatusTemporaryRedirect)
		}, federation.ErrTemporarilyUnavailable, false, 307, "", ""},
		{"ShouldRefuseContentType", testAnswer(200, federation.MediaTypeEntityStatement, "a"), federation.ErrInvalidTrustChain, true, 0, "", "content type"},
		{"ShouldRefuseLargeResponse", testAnswer(200, federation.MediaTypeExplicitRegistrationResponse, strings.Repeat("a", 1<<20+1)), federation.ErrInvalidTrustChain, true, 0, "", "larger"},
		{"ShouldNotRetryLostResponse", func(_ http.ResponseWriter, _ *http.Request) { panic(http.ErrAbortHandler) }, federation.ErrTemporarilyUnavailable, true, 0, "", ""},
		{"ShouldNotAcceptResponseWhichEnds", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeExplicitRegistrationResponse)
			rw.Header().Set("Content-Length", "100")

			_, _ = rw.Write([]byte("a"))
		}, federation.ErrTemporarilyUnavailable, true, 0, "", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRegistrar(t)
			client, provider := e.resolved(t)

			e.answer.handler = tc.handler

			registration, err := client.Register(t.Context(), provider, testRegistrationRequest())

			require.ErrorIs(t, err, tc.target)
			assert.ErrorContains(t, err, tc.text)
			assert.Equal(t, tc.may, errors.Is(err, federationclient.ErrMayBeRegistered))
			assert.Nil(t, registration)
			assert.Zero(t, e.storage.registrations.Load())
			e.sent(t, 1)

			var (
				outer  *federation.Error
				remote *federation.EndpointError
			)

			require.ErrorAs(t, err, &outer)
			assert.NotContains(t, outer.Description, "reason")

			if tc.status == 0 {
				return
			}

			require.ErrorAs(t, err, &remote)
			assert.Equal(t, tc.status, remote.Status)
			assert.Equal(t, tc.code, remote.Code)

			if tc.code != "" {
				assert.ErrorContains(t, err, `a \"reason\" \a`)
			}
		})
	}

	t.Run("ShouldMakeOneBoundedRequestWithoutCookies", func(t *testing.T) {
		e := newTestRegistrar(t)
		_, provider := e.resolved(t)

		jar, err := cookiejar.New(nil)
		require.NoError(t, err)

		u, err := url.Parse(testRegistrationEndpoint)
		require.NoError(t, err)

		jar.SetCookies(u, []*http.Cookie{{Name: "a", Value: "b"}})

		config := e.config()
		config.HTTPClient.RetryMax = 3
		config.HTTPClient.HTTPClient.Jar = jar

		next := config.HTTPClient.HTTPClient.Transport

		config.HTTPClient.HTTPClient.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == testRegistrationHost {
				deadline, ok := r.Context().Deadline()

				assert.True(t, ok)
				assert.LessOrEqual(t, time.Until(deadline), 30*time.Second)
				assert.Empty(t, r.Cookies())
			}

			return next.RoundTrip(r)
		})

		e.answer.handler = testAnswer(http.StatusServiceUnavailable, "text/plain", "")

		client, err := federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		e.sent(t, 1)
	})

	t.Run("ShouldNotPrintSecretOfRefusedResponse", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.policy("a", `{"value":"x"}`)

		client, provider := e.resolved(t)

		for i, change := range []func(claims map[string]any){
			func(claims map[string]any) { claims["iss"] = testEvilID },
			func(claims map[string]any) { testParty(claims)["a"] = testSecret },
			func(claims map[string]any) { testParty(claims)["client_id"] = 1 },
			func(claims map[string]any) { claims["trust_anchor"] = testEvilID },
		} {
			e.f.SetNow(e.f.Now().Add(time.Second))

			e.answer.claims = func(claims map[string]any) {
				testParty(claims)["client_secret"] = testSecret

				change(claims)
			}

			_, err := client.Register(t.Context(), provider, testRegistrationRequest())
			require.Error(t, err, i)
			assert.NotContains(t, fmt.Sprintf("%v %+v %#v", err, err, errors.Unwrap(err)), testSecret)
		}
	})
}

func TestRegisterFresh(t *testing.T) {
	// 1.0 Section 12.2.5 step 1: the keys are those of the Trust Chain which was resolved for the request.
	t.Run("ShouldAcceptKeyWhichReplacedAnother", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.cache = federation.NewMemoryStatementCache()

		client, provider := e.resolved(t)

		op := e.f.Entity(testProviderID)
		op.AddKey()
		op.SignWithNewKey()

		request := testRegistrationRequest()
		request.PeerTrustChain = true

		registration, err := client.Register(t.Context(), provider, request)
		require.NoError(t, err)
		assert.NotEqual(t, provider.TrustChain, registration.TrustChain)
		assert.Equal(t, registration.TrustChain, e.sent(t, 1)[0].statement.PeerTrustChainHeader())

		stored, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, registration, stored)
	})

	t.Run("ShouldRefuseKeyWhichTheSuperiorWithdrew", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		op := e.f.Entity(testProviderID)
		e.answer.signer = op.Signer()
		op.RotateKey()

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)
		assert.ErrorContains(t, err, "signed with a key")
	})

	t.Run("ShouldRegisterForTheFullTimeBeforeTheExpiry", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.answer.claims = func(claims map[string]any) { claims["exp"] = e.f.Now().Add(100 * time.Hour).Unix() }

		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(first.ExpiresAt.Add(-time.Minute))

		renewed, err := client.Register(t.Context(), provider, testReplacing(first))
		require.NoError(t, err)
		assert.Equal(t, e.f.Now().Add(federationtest.DefaultLifetime), renewed.ExpiresAt)
		assert.Equal(t, renewed.ExpiresAt.Unix(), e.sent(t, 2)[1].statement.ExpiresAt)
	})

	t.Run("ShouldRequestEndpointWhichIsPublishedNow", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		metadata := testRegistrarMetadata()
		metadata["federation_registration_endpoint"] = "https://register.example/moved"
		e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.Equal(t, "/moved", e.sent(t, 1)[0].path)
	})

	t.Run("ShouldSendNothingWhenTheProviderIsNotResolved", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		e.f.Fail("op.example", http.StatusServiceUnavailable)

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		e.sent(t, 0)
	})
}

func TestRegisterStored(t *testing.T) {
	t.Run("ShouldReturnStoredRegistration", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		changed := testRegistrationRequest()
		changed.Metadata["client_name"] = "changed"

		for _, request := range []federationclient.RegistrationRequest{testRegistrationRequest(), changed} {
			registration, err := client.Register(t.Context(), provider, request)
			require.NoError(t, err)
			assert.Equal(t, first, registration)
		}

		e.sent(t, 1)

		changed.Replaces = first

		second, err := client.Register(t.Context(), provider, changed)
		require.NoError(t, err)
		assert.Equal(t, "changed", second.Metadata["client_name"])
		e.sent(t, 2)

		// Another caller had the first one as well, which is replaced already.
		e.f.SetNow(e.f.Now().Add(time.Second))

		third, err := client.Register(t.Context(), provider, testReplacing(first))
		require.NoError(t, err)
		assert.Equal(t, second, third)
		e.sent(t, 2)
	})

	t.Run("ShouldRegisterOnceForCallersWhichFoundNothing", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		var calls atomic.Int64

		e.storage.getRegistration = func(ctx context.Context, key string) (*federationclient.Registration, error) {
			registration, err := e.storage.Storage.GetRegistration(ctx, key)

			time.Sleep(time.Duration(calls.Add(1)%5) * 10 * time.Millisecond)

			return registration, err
		}

		// Each request has another 'iat'.
		e.answer.claims = func(_ map[string]any) { e.f.SetNow(e.f.Now().Add(time.Second)) }

		var (
			read, done sync.WaitGroup
			secrets    sync.Map
		)

		read.Add(20)

		for i := range 20 {
			done.Go(func() {
				_, err := client.Registration(t.Context(), provider)
				assert.ErrorIs(t, err, federationclient.ErrNotRegistered)

				read.Done()
				read.Wait()

				time.Sleep(time.Duration(i) * 10 * time.Millisecond)

				registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
				if assert.NoError(t, err) {
					secrets.Store(registration.Response, true)
				}
			})
		}

		done.Wait()
		e.sent(t, 1)
	})
}

func TestRegisterRenewal(t *testing.T) {
	t.Run("ShouldReplaceRegistration", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		var count atomic.Int64

		e.answer.claims = func(claims map[string]any) {
			testParty(claims)["client_secret"] = fmt.Sprintf("secret-%d", count.Add(1))
		}

		request := testRegistrationRequest()

		for i := range 2 {
			registration, err := client.Register(t.Context(), provider, request)
			require.NoError(t, err)

			stored, err := client.Registration(t.Context(), provider)
			require.NoError(t, err)
			assert.Equal(t, fmt.Sprintf("secret-%d", i+1), registration.ClientSecret)
			assert.Equal(t, registration, stored)

			request = testReplacing(registration)

			e.f.SetNow(e.f.Now().Add(time.Second))
		}

		sent := e.sent(t, 2)
		assert.Greater(t, sent[1].statement.IssuedAt, sent[0].statement.IssuedAt)
	})

	t.Run("ShouldRefuseReplacesWhichIsNotARegistrationAtTheProvider", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		other := *first
		other.Provider = "https://oq.example"

		for _, replaced := range []*federationclient.Registration{
			{},
			{Provider: testProviderID, ClientID: first.ClientID, ClientSecret: testSecret},
			&other,
		} {
			registration, err := client.Register(t.Context(), provider, testReplacing(replaced))
			require.ErrorIs(t, err, federation.ErrServerError)
			require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
			assert.ErrorContains(t, err, "Replaces")
			assert.NotContains(t, err.Error(), testSecret)
			assert.Nil(t, registration)
		}

		e.sent(t, 1)
	})

	// A provider refuses a request which is not issued later than the last one.
	t.Run("ShouldWaitForTheNextSecond", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		time.AfterFunc(200*time.Millisecond, func() { e.f.SetNow(e.f.Now().Add(time.Second)) })

		_, err = client.Register(t.Context(), provider, testReplacing(first))
		require.NoError(t, err)

		sent := e.sent(t, 2)
		assert.Greater(t, sent[1].statement.IssuedAt, sent[0].statement.IssuedAt)
	})

	t.Run("ShouldRefuseResponseWhichWasStored", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))
		e.answer.handler = testAnswer(http.StatusOK, federation.MediaTypeExplicitRegistrationResponse, first.Response)

		_, err = client.Register(t.Context(), provider, testReplacing(first))
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)
		assert.ErrorContains(t, err, "earlier")
	})

	t.Run("ShouldPermitClockOfProviderToBeAhead", func(t *testing.T) {
		for seconds, accepted := range map[int64]bool{10: true, 11: false} {
			e := newTestRegistrar(t)
			client, provider := e.resolved(t)

			e.answer.claims = func(claims map[string]any) { claims["iat"] = e.f.Now().Unix() + seconds }

			_, err := client.Register(t.Context(), provider, testRegistrationRequest())

			if accepted {
				require.NoError(t, err)

				_, err = client.Registration(t.Context(), provider)
				require.NoError(t, err)

				continue
			}

			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
			assert.ErrorContains(t, err, "'iat'")
		}
	})

	t.Run("ShouldNotPermitClockOfProviderToBeAheadWithoutClockSkew", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.skew = -time.Second

		client, provider := e.resolved(t)

		e.answer.claims = func(claims map[string]any) { claims["iat"] = e.f.Now().Unix() + 1 }

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "'iat'")
	})

	t.Run("ShouldNotPermitExpiredResponseWithinTheClockSkew", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.skew = time.Minute

		client, provider := e.resolved(t)

		e.answer.claims = func(claims map[string]any) { claims["exp"] = e.f.Now().Unix() }

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "expired")
	})

	// 1.0 Section 12.2.3: the Claim is OPTIONAL in the response.
	t.Run("ShouldNotReportAbsentJWKS", func(t *testing.T) {
		errs := make(chan error, 4)

		e := newTestRegistrar(t)
		e.onError = func(_ context.Context, err error) { errs <- err }
		client, provider := e.resolved(t)

		e.answer.claims = func(claims map[string]any) { delete(claims, "jwks") }

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		// What the next call reports is all there is.
		e.f.SetNow(e.f.Now().Add(time.Hour - time.Second))

		e.answer.claims = nil
		e.storage.setRegistration = func(_ context.Context, _ string, _ *federationclient.Registration) error { return errTest }

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		require.ErrorIs(t, testReceived(t, errs), errTest)
		assert.Empty(t, errs)
	})

	t.Run("ShouldReportAnotherJWKS", func(t *testing.T) {
		errs := make(chan error, 4)

		e := newTestRegistrar(t)
		e.onError = func(_ context.Context, err error) { errs <- err }
		client, provider := e.resolved(t)

		e.answer.claims = func(claims map[string]any) {
			claims["jwks"], _ = e.f.Entity(testProviderID).Signer().PublicKeys(context.Background())
		}

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.ErrorContains(t, testReceived(t, errs), "'jwks'")
	})
}

func TestRegisterUncertain(t *testing.T) {
	uncertain := testAnswer(http.StatusBadGateway, "text/plain", "")

	prepare := func(t *testing.T) (e *testRegistrar, client *federationclient.Client, provider *federationclient.Provider, errs chan error) {
		t.Helper()

		errs = make(chan error, 16)

		e = newTestRegistrar(t)
		e.onError = func(_ context.Context, err error) { errs <- err }
		e.answer.claims = func(claims map[string]any) { testParty(claims)["client_secret"] = testSecret }

		client, provider = e.resolved(t)

		return e, client, provider, errs
	}

	failing := func(_ context.Context, _ string, _ *federationclient.Registration) error { return errTest }

	t.Run("ShouldKeepRegistrationWhichIsNotStored", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		e.storage.setRegistration = failing

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		err = testReceived(t, errs)
		require.ErrorIs(t, err, errTest)
		assert.NotContains(t, err.Error(), testSecret)

		// It is stored again after each rest.
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		kept, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, registration, kept)
		require.ErrorIs(t, testReceived(t, errs), errTest)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		kept, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.Equal(t, registration, kept)
		require.ErrorIs(t, testReceived(t, errs), errTest)
		e.sent(t, 1)

		// The Storage can not be read as well.
		e.storage.getRegistration = func(_ context.Context, _ string) (*federationclient.Registration, error) { return nil, errTest }

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		for range 2 {
			kept, err = client.Registration(t.Context(), provider)
			require.NoError(t, err)
			assert.Equal(t, registration, kept)
		}

		require.ErrorIs(t, testReceived(t, errs), errTest)
		assert.Never(t, func() bool { return len(errs) != 0 }, 50*time.Millisecond, 5*time.Millisecond)

		// Nothing is sent for a renewal which can not be stored.
		_, err = client.Register(t.Context(), provider, testReplacing(registration))
		require.ErrorIs(t, err, errTest)
		e.sent(t, 1)

		e.storage.getRegistration, e.storage.setRegistration = nil, nil

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.Registration(t.Context(), provider)
		require.NoError(t, err)

		other := e.client(t)

		require.Eventually(t, func() bool {
			stored, err := other.Registration(t.Context(), provider)

			return err == nil && stored.Response == registration.Response
		}, 5*time.Second, 10*time.Millisecond)

		e.f.SetNow(registration.ExpiresAt)

		_, err = client.Registration(t.Context(), provider)
		require.Error(t, err)
	})

	t.Run("ShouldTryToStoreKeptRegistrationOnceForEachRest", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		e.storage.setRegistration = failing

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		require.ErrorIs(t, testReceived(t, errs), errTest)

		var reads atomic.Int64

		e.storage.getRegistration = func(ctx context.Context, key string) (*federationclient.Registration, error) {
			reads.Add(1)

			return e.storage.Storage.GetRegistration(ctx, key)
		}

		// A call of Registration which does not store reads the Storage once.
		for range 8 {
			_, err = client.Registration(t.Context(), provider)
			require.NoError(t, err)
		}

		assert.Never(t, func() bool { return reads.Load() != 8 }, 50*time.Millisecond, 5*time.Millisecond)

		for attempts := int64(1); attempts <= 3; attempts++ {
			for range 8 {
				kept, err := client.Registration(t.Context(), provider)
				require.NoError(t, err)
				assert.Equal(t, registration, kept)

				// A call of Register returns after what a call of Registration began.
				kept, err = client.Register(t.Context(), provider, testRegistrationRequest())
				require.NoError(t, err)
				assert.Equal(t, registration, kept)
			}

			assert.Equal(t, attempts, e.storage.registrations.Load())
			assert.Never(t, func() bool { return len(errs) != 0 }, 50*time.Millisecond, 5*time.Millisecond)

			e.f.SetNow(e.f.Now().Add(testMemoryLifespan - time.Second))

			_, err = client.Register(t.Context(), provider, testRegistrationRequest())
			require.NoError(t, err)
			assert.Equal(t, attempts, e.storage.registrations.Load())

			e.f.SetNow(e.f.Now().Add(time.Second))

			_, err = client.Registration(t.Context(), provider)
			require.NoError(t, err)
			require.ErrorIs(t, testReceived(t, errs), errTest)
		}

		e.sent(t, 1)
	})

	t.Run("ShouldKeepRegistrationWhenStoragePanics", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		e.storage.setRegistration = func(_ context.Context, _ string, _ *federationclient.Registration) error { panic("the storage") }

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		err = testReceived(t, errs)
		require.ErrorIs(t, err, federation.ErrServerError)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		require.ErrorContains(t, err, "panicked")
		assert.NotContains(t, err.Error(), testSecret)

		kept, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, registration, kept)
	})

	t.Run("ShouldNotKeepWhatSetRegistrationChanged", func(t *testing.T) {
		e, client, provider, _ := prepare(t)

		e.storage.setRegistration = func(_ context.Context, _ string, registration *federationclient.Registration) error {
			registration.ClientSecret, registration.TrustChain[0], registration.Metadata["client_name"] = "evil", "evil", "evil"

			return errTest
		}

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		kept, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)

		for _, r := range []*federationclient.Registration{registration, kept} {
			assert.Equal(t, testSecret, r.ClientSecret)
			assert.Equal(t, provider.TrustChain[0], r.TrustChain[0])
			assert.Equal(t, "rp", r.Metadata["client_name"])
		}
	})

	t.Run("ShouldStoreKeptRegistrationWithRegister", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		e.storage.setRegistration = failing

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		require.ErrorIs(t, testReceived(t, errs), errTest)

		e.storage.setRegistration = nil

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		stored, err := e.client(t).Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, registration, stored)
		e.sent(t, 1)
	})

	t.Run("ShouldNotReturnKeptRegistrationWhichIsExpired", func(t *testing.T) {
		e, client, provider, _ := prepare(t)

		e.storage.setRegistration = failing

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(registration.ExpiresAt)

		_, err = client.Registration(t.Context(), provider)
		require.ErrorIs(t, err, federationclient.ErrNotRegistered)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		e.sent(t, 2)
	})

	// Nothing is sent by what stores a kept Registration again.
	t.Run("ShouldNotDoubtWhatIsStoredAgain", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		e.storage.setRegistration = failing

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		require.ErrorIs(t, testReceived(t, errs), errTest)

		entered, open := make(chan struct{}), make(chan struct{})

		e.storage.setRegistration = func(_ context.Context, _ string, _ *federationclient.Registration) error {
			close(entered)
			<-open

			return nil
		}

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.Registration(t.Context(), provider)
		require.NoError(t, err)

		testNext(t, entered)

		within, cancel := context.WithCancel(t.Context())
		ctx := &testJoining{Context: within, joined: make(chan struct{})}
		returned := make(chan error, 1)

		go func() {
			_, err := client.Register(ctx, provider, testRegistrationRequest())
			returned <- err
		}()

		testNext(t, ctx.joined)
		cancel()

		err = testReceived(t, returned)

		close(open)

		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
	})

	t.Run("ShouldReturnRegistrationOfAnotherInstanceInPlaceOfKept", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		e.storage.setRegistration = failing

		kept, err := client.Register(t.Context(), provider, testReplacing(first))
		require.NoError(t, err)
		require.ErrorIs(t, testReceived(t, errs), errTest)

		// The Storage still has the first.
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		found, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, kept, found)
		require.ErrorIs(t, testReceived(t, errs), errTest)

		e.f.SetNow(e.f.Now().Add(time.Second))

		e.storage.setRegistration = nil

		other, err := e.client(t).Register(t.Context(), provider, testReplacing(first))
		require.NoError(t, err)

		for range 2 {
			found, err = client.Registration(t.Context(), provider)
			require.NoError(t, err)
			assert.Equal(t, other, found)
		}
	})

	t.Run("ShouldReturnAndReplaceDoubtfulRegistration", func(t *testing.T) {
		e, client, provider, _ := prepare(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		e.answer.handler = uncertain

		_, err = client.Register(t.Context(), provider, testReplacing(first))
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)

		stored, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, first, stored)

		e.f.SetNow(e.f.Now().Add(time.Second))

		e.answer.handler = nil

		second, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.NotEqual(t, first.Response, second.Response)
		e.sent(t, 3)

		again, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.Equal(t, second, again)
		e.sent(t, 3)
	})

	t.Run("ShouldNotDoubtRegistrationAfterARefusal", func(t *testing.T) {
		e, client, provider, _ := prepare(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		e.answer.handler = testAnswer(http.StatusBadRequest, "application/json", `{"error":"invalid_request"}`)

		_, err = client.Register(t.Context(), provider, testReplacing(first))
		require.Error(t, err)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)

		again, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		assert.Equal(t, first, again)
		e.sent(t, 2)
	})

	t.Run("ShouldReportErrorWithoutCaller", func(t *testing.T) {
		e, client, provider, errs := prepare(t)

		entered, open := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(open) })

		t.Cleanup(release)

		e.answer.handler = func(rw http.ResponseWriter, r *http.Request) {
			close(entered)
			<-open
			uncertain(rw, r)
		}

		ctx, cancel := context.WithCancel(t.Context())
		returned := make(chan error, 1)

		go func() {
			_, err := client.Register(ctx, provider, testRegistrationRequest())
			returned <- err
		}()

		testNext(t, entered)
		cancel()

		err := testReceived(t, returned)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)

		release()

		err = testReceived(t, errs)
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)

		// An error which is returned is not reported.
		e.f.SetNow(e.f.Now().Add(time.Second))

		e.answer.handler = uncertain

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.Error(t, err)
		time.Sleep(50 * time.Millisecond)
		assert.Empty(t, errs)
	})

	t.Run("ShouldNotDoubtRegistrationWhenFetcherPanicsBeforeRequest", func(t *testing.T) {
		e := newTestRegistrar(t)
		e.panics = &atomic.Bool{}

		client, provider := e.resolved(t)

		e.panics.Store(true)

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())

		require.ErrorIs(t, err, federation.ErrServerError)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		e.sent(t, 0)
	})

	t.Run("ShouldReturnErrorWhenGetPanics", func(t *testing.T) {
		e, client, provider, _ := prepare(t)

		e.storage.getRegistration = func(_ context.Context, _ string) (*federationclient.Registration, error) { panic("a") }

		_, err := client.Registration(t.Context(), provider)
		require.ErrorIs(t, err, federation.ErrServerError)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())

		require.ErrorIs(t, err, federation.ErrServerError)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		e.sent(t, 0)
	})

	t.Run("ShouldRecoverFromPanic", func(t *testing.T) {
		e := newTestRegistrar(t)

		var panics atomic.Bool

		config := e.config()

		config.HTTPClient = &retryablehttp.Client{HTTPClient: config.HTTPClient.HTTPClient, RequestLogHook: func(_ retryablehttp.Logger, _ *http.Request, _ int) {
			if panics.Load() {
				panic("a")
			}
		}}

		client, err := federationclient.New(config)
		require.NoError(t, err)

		provider, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		panics.Store(true)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.ErrorIs(t, err, federation.ErrServerError)
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)

		panics.Store(false)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)
		e.sent(t, 1)
	})
}

func TestRegisterConcurrent(t *testing.T) {
	t.Run("ShouldShareOneRegistration", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		entered, open := e.block()

		var (
			wg      sync.WaitGroup
			results = make([]*federationclient.Registration, 8)
		)

		start := func(i int) (joined chan struct{}) {
			ctx := &testJoining{Context: t.Context(), joined: make(chan struct{})}

			wg.Go(func() {
				var err error

				results[i], err = client.Register(ctx, provider, testRegistrationRequest())
				assert.NoError(t, err)
			})

			return ctx.joined
		}

		start(0)
		testNext(t, entered)

		for i := 1; i < len(results); i++ {
			testNext(t, start(i))
		}

		close(open)
		wg.Wait()

		e.sent(t, 1)

		for _, result := range results[1:] {
			assert.Equal(t, results[0], result)
			assert.NotSame(t, results[0], result)
		}
	})

	t.Run("ShouldNotShareAnotherRequest", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		first, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		entered, open := make(chan struct{}), make(chan struct{})

		e.answer.handler = func(rw http.ResponseWriter, r *http.Request) {
			close(entered)
			<-open
			testAnswer(http.StatusBadRequest, "application/json", `{"error":"invalid_client_metadata"}`)(rw, r)
		}

		var wg sync.WaitGroup

		wg.Go(func() {
			_, err := client.Register(t.Context(), provider, testReplacing(first))
			assert.ErrorIs(t, err, federation.ErrInvalidMetadata)
		})

		testNext(t, entered)

		ctx := &testJoining{Context: t.Context(), joined: make(chan struct{})}

		wg.Go(func() {
			request := testReplacing(first)
			request.Metadata["client_name"] = "second"

			registration, err := client.Register(ctx, provider, request)
			if assert.NoError(t, err) {
				assert.Equal(t, "second", registration.Metadata["client_name"])
			}
		})

		testNext(t, ctx.joined)
		e.sent(t, 2)
		e.answer.handler = nil
		e.f.SetNow(e.f.Now().Add(time.Second))
		close(open)
		wg.Wait()
		e.sent(t, 3)
	})

	t.Run("ShouldStoreRegistrationAfterTheContextEnded", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		entered, open := e.block()
		release := sync.OnceFunc(func() { close(open) })

		t.Cleanup(release)

		ctx, cancel := context.WithCancel(t.Context())
		errs := make(chan error, 1)

		go func() {
			_, err := client.Register(ctx, provider, testRegistrationRequest())
			errs <- err
		}()

		testNext(t, entered)
		cancel()

		err := testReceived(t, errs)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, federationclient.ErrMayBeRegistered)

		release()

		require.Eventually(t, func() bool {
			_, err := client.Registration(t.Context(), provider)

			return err == nil
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("ShouldNotStartWithAContextWhichEnded", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := client.Register(ctx, provider, testRegistrationRequest())
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, federationclient.ErrMayBeRegistered)
		e.sent(t, 0)
	})
}

func TestRegistration(t *testing.T) {
	t.Run("ShouldReturnErrNotFoundWithoutRegistration", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		registration, err := client.Registration(t.Context(), provider)
		require.ErrorIs(t, err, federationclient.ErrNotRegistered)
		assert.Nil(t, registration)
	})

	t.Run("ShouldReturnErrNotFoundAfterExpiry", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.SetNow(registration.ExpiresAt.Add(-time.Second))

		_, err = client.Registration(t.Context(), provider)
		require.NoError(t, err)

		e.f.SetNow(registration.ExpiresAt)

		_, err = client.Registration(t.Context(), provider)
		require.ErrorIs(t, err, federationclient.ErrNotRegistered)
	})

	t.Run("ShouldReturnErrorOfStorage", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		e.storage.getRegistration = func(_ context.Context, _ string) (*federationclient.Registration, error) { return nil, errTest }

		_, err := client.Registration(t.Context(), provider)
		require.ErrorIs(t, err, errTest)
		require.ErrorIs(t, err, federation.ErrServerError)

		_, err = client.Registration(t.Context(), nil)
		require.ErrorIs(t, err, federation.ErrServerError)
	})

	t.Run("ShouldNotShareMemory", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		registration.Metadata["client_name"], registration.TrustChain[0] = "evil", "evil"

		stored, err := client.Registration(t.Context(), provider)
		require.NoError(t, err)
		assert.Equal(t, "rp", stored.Metadata["client_name"])
	})

	// The provider has one registration of the Relying Party, whichever Trust Anchor a later call selects.
	t.Run("ShouldReturnRegistrationForAnotherTrustAnchorOfTheProvider", func(t *testing.T) {
		e := newTestRegistrar(t)
		client, provider := e.resolved(t)

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		e.f.Entity(testIntermediateID).SetAuthorityHints(testAnchorID, testOtherAnchorID)
		e.f.Handle("tb.example", e.superior(t, testOtherAnchorID, testIntermediateID))

		other, err := client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(testOtherAnchorID))
		require.NoError(t, err)
		require.Equal(t, testOtherAnchorID, other.TrustAnchor)

		stored, err := client.Registration(t.Context(), other)
		require.NoError(t, err)
		assert.Equal(t, registration, stored)
	})

	changes := []struct {
		name   string
		change func(t *testing.T, e *testRegistrar, entry *federationclient.Registration)
		found  bool
	}{
		{"ShouldIgnoreChangedFields", func(_ *testing.T, _ *testRegistrar, entry *federationclient.Registration) {
			entry.ClientID, entry.ClientSecret, entry.Provider, entry.TrustAnchor = "evil", "evil", testEvilID, testEvilID
			entry.ExpiresAt = entry.ExpiresAt.Add(1000 * time.Hour)
			entry.Metadata = map[string]any{"client_name": "evil"}
		}, true},
		{"ShouldAcceptSerializedEntry", func(t *testing.T, _ *testRegistrar, entry *federationclient.Registration) {
			raw, err := json.Marshal(entry)
			require.NoError(t, err)

			*entry = federationclient.Registration{}

			require.NoError(t, json.Unmarshal(raw, entry))
		}, true},
		{"ShouldNotReturnResponseOfAnotherSigner", func(t *testing.T, e *testRegistrar, entry *federationclient.Registration) {
			entry.Response = e.respond(t, e.last(), e.f.Entity(testClientID).Signer(), nil)
		}, false},
		{"ShouldNotReturnResponseForAnotherRelyingParty", func(t *testing.T, e *testRegistrar, entry *federationclient.Registration) {
			entry.Response = e.respond(t, e.last(), nil, func(claims map[string]any) { claims["aud"], claims["sub"] = testEvilID, testEvilID })
		}, false},
		{"ShouldNotReturnTrustChainOfAnotherEntity", func(_ *testing.T, e *testRegistrar, entry *federationclient.Registration) {
			entry.TrustChain = e.f.Entity(testClientID).Chain(testAnchorID)
		}, false},
		{"ShouldNotReturnEmptyEntry", func(_ *testing.T, _ *testRegistrar, entry *federationclient.Registration) {
			*entry = federationclient.Registration{}
		}, false},
	}

	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRegistrar(t)
			client, provider := e.resolved(t)

			registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
			require.NoError(t, err)

			e.storage.getRegistration = func(ctx context.Context, key string) (*federationclient.Registration, error) {
				entry, err := e.storage.Storage.GetRegistration(ctx, key)
				require.NoError(t, err)

				tc.change(t, e, entry)

				return entry, nil
			}

			stored, err := client.Registration(t.Context(), provider)

			if !tc.found {
				require.ErrorIs(t, err, federationclient.ErrNotRegistered)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, registration, stored)
		})
	}

	t.Run("ShouldStoreWithAKeyWhichDoesNotChange", func(t *testing.T) {
		e := newTestRegistrar(t)

		var registered string

		e.storage.setRegistration = func(ctx context.Context, key string, registration *federationclient.Registration) error {
			registered = key

			return e.storage.Storage.SetRegistration(ctx, key, registration)
		}

		client, provider := e.resolved(t)

		_, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		assert.Regexp(t, "^[0-9a-f]{64}$", registered)

		// The key is that of a later version too.
		sum := sha256.Sum256([]byte("registration\x00" + testClientID + "\x00" + testProviderID))
		assert.Equal(t, hex.EncodeToString(sum[:]), registered)
	})

	t.Run("ShouldNotLogCredentials", func(t *testing.T) {
		registration := federationclient.Registration{ClientID: testAssignedID, ClientSecret: testSecret, RegistrationAccessToken: testAccessToken, Response: "response"}

		buffer := &bytes.Buffer{}

		for _, handler := range []slog.Handler{slog.NewJSONHandler(buffer, nil), slog.NewTextHandler(buffer, nil)} {
			for _, value := range []any{registration, &registration, slog.GroupValue(slog.Any("r", registration))} {
				buffer.Reset()
				slog.New(handler).Info("registered", "registration", value)

				assert.Contains(t, buffer.String(), testAssignedID)

				for _, secret := range []string{testSecret, testAccessToken, "response"} {
					assert.NotContains(t, buffer.String(), secret)
				}
			}
		}
	})

	t.Run("ShouldNotPrintCredentials", func(t *testing.T) {
		registration := federationclient.Registration{ClientID: testAssignedID, ClientSecret: testSecret, RegistrationAccessToken: testAccessToken, Response: "response"}

		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			for _, value := range []any{registration, &registration, []any{registration}, struct{ R federationclient.Registration }{registration}} {
				text := fmt.Sprintf(verb, value)

				assert.Contains(t, text, testAssignedID)

				for _, secret := range []string{testSecret, testAccessToken, "response"} {
					assert.NotContains(t, text, secret)
					assert.NotContains(t, text, fmt.Sprintf("%x", secret))
				}
			}
		}
	})
}

func TestRequestRegistration(t *testing.T) {
	prepare := func(t *testing.T, party map[string]any) (e *testRegistrar, client *federationclient.Client, provider *federationclient.Provider, registration *federationclient.Registration) {
		t.Helper()

		e = newTestRegistrar(t)
		client, provider = e.resolved(t)

		e.answer.claims = func(claims map[string]any) { maps.Copy(testParty(claims), party) }

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		return e, client, provider, registration
	}

	t.Run("ShouldUseAssignedClientID", func(t *testing.T) {
		e, client, provider, registration := prepare(t, nil)

		// A change of the caller has no effect.
		registration.ClientID = testEvilID

		request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Claims: map[string]any{"client_id": testAssignedID}, Registration: registration})
		require.NoError(t, err)

		_, payload := testVerified(t, request, &e.key.PublicKey)
		assert.Equal(t, testAssignedID, payload["iss"])
		assert.Equal(t, testAssignedID, payload["client_id"])
		assert.Equal(t, testProviderID, payload["aud"])
		assert.NotContains(t, payload, "sub")

		assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})
		require.NoError(t, err)

		_, payload = testVerified(t, assertion, &e.key.PublicKey)
		assert.Equal(t, testAssignedID, payload["iss"])
		assert.Equal(t, testAssignedID, payload["sub"])
		assert.Equal(t, testProviderID, payload["aud"])

		_, err = client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Claims: map[string]any{"client_id": testClientID}, Registration: registration})
		require.ErrorIs(t, err, federation.ErrServerError)
	})

	t.Run("ShouldExpireWithRegistration", func(t *testing.T) {
		e, client, provider, registration := prepare(t, nil)

		e.f.SetNow(registration.ExpiresAt.Add(-20 * time.Second))

		assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})
		require.NoError(t, err)

		_, payload := testVerified(t, assertion, &e.key.PublicKey)
		assert.Equal(t, float64(registration.ExpiresAt.Unix()), payload["exp"])

		// The key can take time to obtain.
		e.during = func() { e.f.SetNow(registration.ExpiresAt) }

		_, err = client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		e.during = nil

		_, err = client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		_, err = client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Registration: registration})
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseRegistrationOfAnotherProvider", func(t *testing.T) {
		e, client, _, registration := prepare(t, nil)

		const id = "https://oq.example"

		metadata := testRegistrarMetadata()
		metadata["issuer"] = id

		e.f.AddEntity(id, testIntermediateID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

		other, err := client.Provider(t.Context(), id)
		require.NoError(t, err)

		_, err = client.ClientAssertion(t.Context(), other, federationclient.ClientAssertionOptions{Registration: registration})
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		_, err = client.RequestObject(t.Context(), other, federationclient.RequestObjectOptions{Registration: registration})
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		_, err = client.ClientAssertion(t.Context(), other, federationclient.ClientAssertionOptions{Registration: &federationclient.Registration{}})
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
	})

	// 1.0 Section 12.1.4: the method which the OpenID Provider registered is mutually supported.
	for name, methods := range map[string]any{
		"ShouldSignClientAssertionForRegisteredMethodWithoutMethodsOfProvider":       nil,
		"ShouldSignClientAssertionForRegisteredMethodWhichProviderDoesNotList":       []string{"client_secret_basic"},
		"ShouldSignClientAssertionForRegisteredMethodWhichProviderListsAsWell":       []string{"private_key_jwt"},
		"ShouldSignClientAssertionForRegisteredMethodWhenProviderListsNoMethodAtAll": []string{},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestRegistrar(t)

			metadata := testRegistrarMetadata()

			if metadata["token_endpoint_auth_methods_supported"] = methods; methods == nil {
				delete(metadata, "token_endpoint_auth_methods_supported")
			}

			e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

			client, provider := e.resolved(t)

			registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
			require.NoError(t, err)
			require.Equal(t, "private_key_jwt", registration.Metadata["token_endpoint_auth_method"])

			assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})

			require.NoError(t, err)
			assert.NotEmpty(t, assertion)

			// Without the Registration the Relying Party is one of Automatic Registration, which has the list alone.
			_, err = client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{})

			if name == "ShouldSignClientAssertionForRegisteredMethodWhichProviderListsAsWell" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, federation.ErrServerError)
			}
		})
	}

	// OpenID Connect Dynamic Client Registration 1.0 Section 2: the default of a registration without the method is
	// client_secret_basic.
	for name, listed := range map[string]bool{
		"ShouldRefuseClientAssertionForRegistrationWithoutMethod":                        false,
		"ShouldRefuseClientAssertionForRegistrationWithoutMethodWhenProviderListsMethod": true,
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestRegistrar(t)

			metadata := testRegistrarMetadata()

			if listed {
				require.Equal(t, []any{"private_key_jwt"}, metadata["token_endpoint_auth_methods_supported"])
			} else {
				delete(metadata, "token_endpoint_auth_methods_supported")
			}

			e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

			client, provider := e.resolved(t)

			e.answer.claims = func(claims map[string]any) { delete(testParty(claims), "token_endpoint_auth_method") }

			registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
			require.NoError(t, err)
			require.NotContains(t, registration.Metadata, "token_endpoint_auth_method")

			_, err = client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "client_secret_basic")
		})
	}

	t.Run("ShouldRefuseClientAssertionForAnotherMethod", func(t *testing.T) {
		_, client, provider, registration := prepare(t, map[string]any{"token_endpoint_auth_method": "client_secret_basic", "client_secret": testSecret})

		_, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})
		require.ErrorIs(t, err, federation.ErrServerError)
		assert.ErrorContains(t, err, "client_secret_basic")

		_, err = client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Registration: registration})
		require.NoError(t, err)
	})

	for name, method := range map[string]any{
		"ShouldRefuseClientAssertionForEmptyMethod":           "",
		"ShouldRefuseClientAssertionForMethodWhichIsNoString": 42,
	} {
		t.Run(name, func(t *testing.T) {
			_, client, provider, registration := prepare(t, map[string]any{"token_endpoint_auth_method": method})

			require.Contains(t, provider.Metadata["token_endpoint_auth_methods_supported"], "private_key_jwt")

			assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{Registration: registration})

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "token_endpoint_auth_method")
			assert.Empty(t, assertion)
		})
	}
}

// testRegistrar is an OpenID Provider with a registration endpoint which answers as the test tells it.
type testRegistrar struct {
	*testRequestEnvironment

	answer struct {
		typ     string
		signer  federation.Signer
		claims  func(claims map[string]any)
		handler http.HandlerFunc
	}

	mu       sync.Mutex
	received []*testRequest
}

type testRequest struct {
	method, path, contentType, accept string
	statement                         *federation.EntityStatement
}

func newTestRegistrar(t *testing.T) (e *testRegistrar) {
	t.Helper()

	e = &testRegistrar{testRequestEnvironment: newTestRequestEnvironment(t)}

	e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: testRegistrarMetadata()})

	e.f.Handle(testRegistrationHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)

		statement, err := federation.ParseEntityStatement(string(body), federation.KindExplicitRegistrationRequest, e.f.Options())
		if !assert.NoError(t, err) || !assert.NoError(t, statement.VerifySignature(statement.JWKS)) {
			return
		}

		e.mu.Lock()
		e.received = append(e.received, &testRequest{method: r.Method, path: r.URL.Path, contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), statement: statement})
		e.mu.Unlock()

		if e.answer.handler != nil {
			e.answer.handler(rw, r)

			return
		}

		rw.Header().Set("Content-Type", federation.MediaTypeExplicitRegistrationResponse)

		_, _ = io.WriteString(rw, e.respond(t, statement, e.answer.signer, e.answer.claims))
	}))

	return e
}

func (e *testRegistrar) respond(t *testing.T, request *federation.EntityStatement, signer federation.Signer, change func(claims map[string]any)) (response string) {
	t.Helper()

	metadata := maps.Clone(request.Metadata[federation.EntityTypeOpenIDRelyingParty])
	metadata["client_id"] = testAssignedID

	jwks, _ := request.RawClaim("jwks")

	claims := map[string]any{
		"iss":             testProviderID,
		"sub":             testClientID,
		"aud":             testClientID,
		"iat":             e.f.Now().Unix(),
		"exp":             e.f.Now().Add(30 * time.Minute).Unix(),
		"jwks":            jwks,
		"trust_anchor":    testAnchorID,
		"authority_hints": request.AuthorityHints[:1],
		"metadata":        map[string]any{federation.EntityTypeOpenIDRelyingParty: metadata},
	}

	if change != nil {
		change(claims)
	}

	if signer == nil {
		signer = e.f.Entity(testProviderID).Signer()
	}

	typ := e.answer.typ

	if typ == "" {
		typ = federation.TypeExplicitRegistrationResponse
	}

	response, err := federation.Sign(context.Background(), signer, typ, claims, nil)
	assert.NoError(t, err)

	return response
}

func (e *testRegistrar) sent(t *testing.T, count int) (requests []*testRequest) {
	t.Helper()

	e.mu.Lock()
	defer e.mu.Unlock()

	require.Len(t, e.received, count)

	return e.received
}

func (e *testRegistrar) last() (request *federation.EntityStatement) {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.received[len(e.received)-1].statement
}

func (e *testRegistrar) block() (entered, open chan struct{}) {
	entered, open = make(chan struct{}, 8), make(chan struct{})

	e.answer.claims = func(_ map[string]any) {
		entered <- struct{}{}

		<-open
	}

	return entered, open
}

func (e *testRegistrar) policy(parameter, operators string) {
	var decoded map[string]json.RawMessage

	if err := json.Unmarshal([]byte(operators), &decoded); err != nil {
		panic(err)
	}

	e.f.Entity(testIntermediateID).SetPolicyFor(testClientID, federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {parameter: decoded}})
}

// superior serves the Entity as a superior of one which names it in its 'authority_hints' alone.
func (e *testRegistrar) superior(t *testing.T, id, subordinate string) (handler http.Handler) {
	t.Helper()

	entity := e.f.Entity(id)
	entity.SetFetchEndpoint(id + "/fetch")

	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fetch" {
			testHandler(entity.SubordinateStatement(subordinate)).ServeHTTP(rw, r)

			return
		}

		testHandler(entity.Configuration()).ServeHTTP(rw, r)
	})
}

func (e *testRegistrar) mark(t *testing.T) (entry federation.TrustMarkEntry) {
	t.Helper()

	const markType = "https://ta.example/mark"

	mark, err := federation.Sign(t.Context(), e.f.Entity(testAnchorID).Signer(), "trust-mark+jwt", map[string]any{
		"iss": testAnchorID, "sub": testClientID, "trust_mark_type": markType, "iat": e.f.Now().Unix(),
	}, nil)
	require.NoError(t, err)

	return federation.TrustMarkEntry{Type: markType, TrustMark: mark}
}

type testTransport func(r *http.Request) (response *http.Response, err error)

func (f testTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	return f(r)
}

// testClockSigner calls during before each signature.
type testClockSigner struct {
	federation.Signer

	during func(call int64)
	calls  atomic.Int64
}

func (s *testClockSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.during(s.calls.Add(1))

	return s.Signer.SigningKey(ctx)
}

// testDeadlineSigner counts the calls without a deadline.
type testDeadlineSigner struct {
	federation.Signer

	calls     atomic.Int64
	unlimited atomic.Int64
}

func (s *testDeadlineSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.count(ctx)

	return s.Signer.SigningKey(ctx)
}

func (s *testDeadlineSigner) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	s.count(ctx)

	return s.Signer.PublicKeys(ctx)
}

func (s *testDeadlineSigner) count(ctx context.Context) {
	s.calls.Add(1)

	if _, ok := ctx.Deadline(); !ok {
		s.unlimited.Add(1)
	}
}

// testJoining is the context of a caller, which Register asks for its end when the caller waits for a registration.
type testJoining struct {
	context.Context

	once   sync.Once
	joined chan struct{}
}

func (c *testJoining) Done() (done <-chan struct{}) {
	c.once.Do(func() { close(c.joined) })

	return c.Context.Done()
}

func testClaims(t *testing.T, compact string) (claims map[string]any) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(payload, &claims))

	return claims
}

func testRegistrarMetadata() (metadata map[string]any) {
	metadata = testMetadata("op")

	metadata["client_registration_types_supported"] = []string{"automatic", "explicit"}
	metadata["federation_registration_endpoint"] = testRegistrationEndpoint

	return metadata
}

func testRegistrationRequest() (request federationclient.RegistrationRequest) {
	return federationclient.RegistrationRequest{
		Metadata:       map[string]any{"client_name": "rp", "redirect_uris": []string{testClientID + "/callback"}},
		AuthorityHints: []string{testIntermediateID},
	}
}

func testReplacing(registration *federationclient.Registration) (request federationclient.RegistrationRequest) {
	request = testRegistrationRequest()
	request.Replaces = registration

	return request
}

func testParty(claims map[string]any) (metadata map[string]any) {
	return claims["metadata"].(map[string]any)[federation.EntityTypeOpenIDRelyingParty].(map[string]any)
}

func testAnswer(status int, contentType, body string) (handler http.HandlerFunc) {
	return func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", contentType)
		rw.WriteHeader(status)

		_, _ = io.WriteString(rw, body)
	}
}
