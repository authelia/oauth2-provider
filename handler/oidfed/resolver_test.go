// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/cimd"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7523"
	"authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/storage"
)

const (
	testHostA  = "a.example"
	testHostB  = "b.example"
	testHostIM = "im.example"
	testHostOP = "op.example"
	testHostRP = "rp.example"

	testA  = "https://" + testHostA
	testB  = "https://" + testHostB
	testIM = "https://" + testHostIM
	testOP = "https://" + testHostOP
	testRP = "https://" + testHostRP

	testCallback = testRP + "/callback"
	testStranger = "https://stranger.example"

	testMarkType = "https://marks.example/certified"
)

func TestResolveAutomatic(t *testing.T) {
	stores := []struct {
		name  string
		store func() testStore
	}{
		{"MemoryStore", func() testStore { return storage.NewMemoryStore() }},
		{"HydratingMemoryStore", func() testStore { return storage.NewHydratingMemoryStore() }},
	}

	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) { testResolveAutomatic(t, s.store) })
	}
}

func testResolveAutomatic(t *testing.T, store func() testStore) {
	newTest := func(t *testing.T, mutate ...func(e *testEnv)) *testEnv {
		return newTestEnv(t, append([]func(e *testEnv){func(e *testEnv) { e.store = store() }}, mutate...)...)
	}

	t.Run("ShouldRegisterOnceAndServeTheStoredRegistration", func(t *testing.T) {
		e := newTest(t)

		client, err := e.resolve(t)
		require.NoError(t, err)

		assert.Equal(t, testRP, client.GetID())
		assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
		assert.False(t, client.IsPublic())
		assert.Nil(t, client.GetClientSecret())

		federated, ok := client.(oauth2.OpenIDFederationClient)
		require.True(t, ok)
		assert.Equal(t, "automatic", federated.GetOpenIDFederationRegistrationType())

		record := e.record(t, testRP)
		require.NotNil(t, record)

		assert.Equal(t, "automatic", record.RegistrationType)
		assert.Equal(t, testA, record.TrustAnchor)
		assert.Equal(t, e.rp.Chain(testA), record.TrustChain)
		assert.Equal(t, testHostRP, record.Domain)
		assert.True(t, record.IssuedAt.Equal(e.f.Now()))
		assert.True(t, record.RegisteredAt.Equal(e.f.Now()))
		assert.True(t, record.ExpiresAt.Equal(e.f.Now().Add(time.Hour)))

		before := e.f.Requests("")

		_, err = e.resolve(t)
		require.NoError(t, err)

		assert.Equal(t, 0, e.f.Requests("")-before)
	})

	t.Run("ShouldBoundRegistrationByMaxLifespan", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

		_, err := e.resolve(t)
		require.NoError(t, err)

		assert.True(t, e.record(t, testRP).ExpiresAt.Equal(e.f.Now().Add(time.Minute)))
	})

	t.Run("ShouldResolveExpiredRegistrationAgain", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.setMetadata(map[string]any{"redirect_uris": []string{testRP + "/next"}})

		client, err := e.resolve(t)
		require.NoError(t, err)

		assert.Equal(t, []string{testRP + "/next"}, client.GetRedirectURIs())
	})

	t.Run("ShouldKeepExpiredRegistrationAndNotServeItWhenTheEntityIsUnavailable", func(t *testing.T) {
		for _, host := range []string{testHostRP, testHostA} {
			e := newTest(t)

			_, err := e.resolve(t)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(time.Hour))
			e.f.Fail(testHostIM, http.StatusServiceUnavailable)
			e.f.Fail(host, http.StatusServiceUnavailable)

			client, err := e.resolve(t)

			assert.Nil(t, client)
			requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
			assert.NotNil(t, e.record(t, testRP))
		}
	})

	t.Run("ShouldKeepExpiredRegistrationOfAnEntityWhichLeftTheFederation", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.a.RemoveSubordinate(testRP)
		e.im.RemoveSubordinate(testRP)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.NotNil(t, e.record(t, testRP))

		e.f.SetNow(e.f.Now().Add(refusalLifespan))
		e.f.Fail(testHostRP, http.StatusServiceUnavailable)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)

		e.f.Fail(testHostRP, http.StatusNotFound)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
	})

	t.Run("ShouldKeepExpiredRegistrationOfAnEntityWhichNoLongerPublishesItsConfiguration", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.f.Fail(testHostRP, http.StatusGone)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.NotNil(t, e.record(t, testRP))
	})

	t.Run("ShouldKeepExpiredRegistrationWhenThePolicyOfASuperiorRefuses", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))

		policy := federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"client_name": {"essential": []byte("true")}}}

		e.a.SetPolicyFor(testRP, policy)
		e.im.SetPolicyFor(testRP, policy)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
		assert.NotNil(t, e.record(t, testRP))
	})

	t.Run("ShouldNotResolveThroughATrustAnchorWhichIsNoLongerTrusted", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.config.Chains = e.chains(t, e.b)
		e.config.Policy = nil

		resolver, err := NewResolver(e.config)
		require.NoError(t, err)

		_, err = resolver.ResolveOpenIDFederationClient(t.Context(), testRP)
		require.NoError(t, err)

		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
	})

	t.Run("ShouldReportIdentifierWithoutAnEntityConfigurationAsNotFound", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), testStranger)
		requireNotFound(t, err)
	})

	t.Run("ShouldResolveThroughTheTrustAnchorOfThePeerTrustChainOnly", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
		require.NoError(t, err)

		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)

		e = newTest(t)
		e.f.Fail(testHostB, http.StatusServiceUnavailable)

		_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldRefusePeerTrustChain", func(t *testing.T) {
		e := newTest(t)

		testCases := []struct {
			name        string
			chain, peer []string
		}{
			{"WhichDoesNotBeginAtThisServer", nil, e.im.Chain(testB)},
			{"WhichDoesNotValidate", nil, []string{"a.b.c"}},
			{"WhichEndsAtAnotherTrustAnchorThanTheTrustChain", e.rp.Chain(testA), e.op.Chain(testB)},
		}

		for _, stored := range []bool{false, true} {
			for _, tc := range testCases {
				t.Run(fmt.Sprintf("%s/%t", tc.name, stored), func(t *testing.T) {
					before := e.f.Requests("")

					_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), tc.chain, tc.peer), testRP)
					requireRefused(t, err, oauth2.ErrInvalidTrustChain)
					assert.Equal(t, 0, e.f.Requests("")-before)
				})
			}

			_, err := e.resolve(t)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldRefusePeerTrustChainToATrustAnchorWhichIsNotConfigured", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.Chains = e.chains(t, e.a) })

		for range 2 {
			before := e.f.Requests("")

			_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
			requireRefused(t, err, oauth2.ErrInvalidTrustAnchor)
			assert.Equal(t, 0, e.f.Requests("")-before)

			_, err = e.resolve(t)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldRefusePeerTrustChainWhoseMetadataPolicyFails", func(t *testing.T) {
		e := newTest(t)
		e.refuseProvider()

		for range 2 {
			before := e.f.Requests("")

			_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testA)), testRP)
			requireRefused(t, err, oauth2.ErrInvalidMetadata)
			assert.Equal(t, 0, e.f.Requests("")-before)

			_, err = e.resolve(t)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldReportFailureToValidatePeerTrustChainAsServerError", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) {
			options := e.f.Options()
			options.PolicyOperators = []federation.PolicyOperator{nil}

			chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
				TrustAnchors: []federation.TrustAnchor{e.a.TrustAnchor()},
				Fetcher:      &federation.HTTPFetcher{Client: e.f.HTTPClient()},
				Options:      options,
			})
			require.NoError(t, err)

			e.config.Chains = chains
		})

		_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testA)), testRP)
		requireRefused(t, err, oauth2.ErrServerError)
	})

	t.Run("ShouldRegisterFromTheTrustChainOfTheRequestWithoutADiscovery", func(t *testing.T) {
		e := newTest(t)

		client, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), e.rp.Chain(testB), e.op.Chain(testB)), testRP)
		require.NoError(t, err)

		assert.Equal(t, testRP, client.GetID())
		assert.Equal(t, 1, e.f.Requests(testHostRP))
		assert.Equal(t, 1, e.f.Requests(testHostIM))
		assert.Equal(t, 2, e.f.Requests(""))
		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
	})

	t.Run("ShouldReplaceRegistrationOnlyWithALaterTrustChain", func(t *testing.T) {
		e := newTest(t)

		older := e.rp.Chain(testA)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err := e.resolve(t)
		require.NoError(t, err)

		stored := e.record(t, testRP)
		before := e.f.Requests("")

		for _, chain := range [][]string{older, e.rp.Chain(testA)} {
			_, err = e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, stored, e.record(t, testRP))
			assert.Equal(t, 1, e.policies())
		}

		assert.Equal(t, 0, e.f.Requests("")-before)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.setMetadata(map[string]any{"redirect_uris": []string{testRP + "/next"}})

		client, err := e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		assert.Equal(t, []string{testRP + "/next"}, client.GetRedirectURIs())
		assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))

		// The Entity Configuration and the statements of the superior are obtained again.
		assert.Equal(t, 2, e.f.Requests(testHostRP))
		assert.Equal(t, 3, e.f.Requests("")-before)
	})

	t.Run("ShouldServeStoredRegistrationWhenALaterTrustChainFailsACheck", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		stored := e.record(t, testRP)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.setMetadata(map[string]any{"token_endpoint_auth_method": "none"})

		client, err := e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		assert.False(t, client.IsPublic())
		assert.Equal(t, stored, e.record(t, testRP))
	})

	t.Run("ShouldNotLetAnInvalidTrustChainHarmTheRegistration", func(t *testing.T) {
		e := newTest(t)

		stranger := e.f.AddEntity(testStranger, testA)

		_, err := e.resolve(t)
		require.NoError(t, err)

		stored, before := e.record(t, testRP), e.f.Requests("")

		for _, chain := range [][]string{{"a.b.c"}, {""}, stranger.Chain(testA), e.rp.Chain(testA)[1:]} {
			_, err = e.resolveWith(t, chain)
			require.NoError(t, err)
		}

		assert.Equal(t, stored, e.record(t, testRP))
		assert.Equal(t, 0, e.f.Requests("")-before)
	})

	t.Run("ShouldDiscoverWhenTheTrustChainOfTheRequestIsNotValid", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolveWith(t, []string{"a.b.c"})
		require.NoError(t, err)
		assert.NotZero(t, e.f.Requests(testHostRP))
	})

	t.Run("ShouldNotRegisterFromTheTrustChainOfAnotherEntity", func(t *testing.T) {
		e := newTest(t)

		chain := e.f.AddEntity(testStranger, testA).Chain(testA)

		client, err := e.resolveWith(t, chain)
		require.NoError(t, err)

		assert.Equal(t, testRP, client.GetID())
		assert.NotZero(t, e.f.Requests(testHostRP))
		assert.Nil(t, e.record(t, testStranger))

		e = newTest(t, func(e *testEnv) { e.config.RequireTrustChain = true })

		_, err = e.resolveWith(t, chain)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Equal(t, 0, e.f.Requests(""))
	})

	t.Run("ShouldTakeATrustChainAsEvidenceForItsRequestOnly", func(t *testing.T) {
		e := newTest(t)

		with := oauth2.WithOpenIDFederationTrustChain(t.Context(), []string{"a.b.c"}, nil)

		for range 2 {
			_, err := e.resolver.ResolveOpenIDFederationClient(with, testStranger)
			requireRefused(t, err, oauth2.ErrInvalidTrustChain)

			_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), testStranger)
			requireNotFound(t, err)
		}

		e.f.Fail("down.example", http.StatusServiceUnavailable)

		_, err := e.resolver.ResolveOpenIDFederationClient(with, "https://down.example")
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)

		_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), "https://down.example")
		requireUndetermined(t, err)
	})

	t.Run("ShouldRequireATrustChain", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.RequireTrustChain = true })

		_, err := e.resolve(t)
		requireNotFound(t, err)

		_, err = e.resolveWith(t, []string{"a.b.c"})
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		assert.Equal(t, 0, e.f.Requests(""))

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		_, err = e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		assert.NotNil(t, e.record(t, testRP))
		assert.Equal(t, 1, e.f.Requests(""))
	})

	t.Run("ShouldRefuseHostWhichIsNotAllowedBeforeARequest", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.AllowedDomainSuffixes = []string{".rp.example", "", "other.example."} })

		for _, id := range []string{testRP, "https://xother.example", "https://127.0.0.1"} {
			_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), id)
			requireNotFound(t, err)
		}

		_, err := e.resolveWith(t, e.rp.Chain(testA))
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		assert.Equal(t, 0, e.f.Requests(""))

		for _, id := range []string{"https://a.rp.example", "https://OTHER.example", "https://b.other.example./x"} {
			before := e.f.Requests("")

			_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), id)
			requireNotFound(t, err)
			assert.Equal(t, 1, e.f.Requests("")-before, id)
		}
	})

	t.Run("ShouldRequireTheRegistrationTypeWhenTheEntityDeclaresTypes", func(t *testing.T) {
		e := newTest(t)

		e.setMetadata(map[string]any{"client_registration_types": []string{"explicit"}})

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
		assert.Nil(t, e.record(t, testRP))

		e.f.SetNow(e.f.Now().Add(refusalLifespan))
		e.setMetadata(map[string]any{"client_registration_types": []string{"explicit", "automatic"}})

		_, err = e.resolve(t)
		require.NoError(t, err)
	})

	t.Run("ShouldAcceptMetadataOfAnOAuthClient", func(t *testing.T) {
		e := newTest(t)

		metadata := e.metadata(nil)

		e.rp.SetMetadata(federation.Metadata{federation.EntityTypeOAuthClient: metadata})

		_, err := e.resolve(t)
		require.NoError(t, err)

		e = newTest(t)
		e.rp.SetMetadata(federation.Metadata{federation.EntityTypeOAuthResource: {}})

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
	})

	t.Run("ShouldRequireATrustMark", func(t *testing.T) {
		testRequiredTrustMarks(t, newTest)
	})

	t.Run("ShouldApplyThePolicy", func(t *testing.T) {
		testPolicy(t, newTest)
	})

	t.Run("ShouldShareOneResolution", func(t *testing.T) {
		e := newTest(t)

		// The RP answers only when every call waits for it, so that no call finds the registration.
		release := make(chan struct{})

		configuration := e.rp.Configuration()

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			<-release

			testWriteStatement(rw, configuration)
		}))

		var (
			wg      sync.WaitGroup
			clients [20]oauth2.Client
			errs    [20]error
		)

		for i := range clients {
			wg.Go(func() { clients[i], errs[i] = e.resolver.ResolveOpenIDFederationClient(context.Background(), testRP) })
		}

		time.Sleep(50 * time.Millisecond)

		close(release)

		wg.Wait()

		for i := range clients {
			require.NoError(t, errs[i])
		}

		assert.NotSame(t, clients[0], clients[1])
		assert.Equal(t, 1, e.f.Requests(testHostRP))
		assert.Equal(t, 1, e.policies())
	})
}

func testRequiredTrustMarks(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	required := func(e *testEnv) { e.config.RequiredTrustMarks = []string{"https://marks.example/other", testMarkType} }

	testCases := []struct {
		name  string
		setup func(t *testing.T, e *testEnv)
		err   *oauth2.RFC6749Error
	}{
		{"ShouldAcceptOneValidMark", func(t *testing.T, e *testEnv) { e.setMarks(e.mark(t, testMarkType, time.Hour)) }, nil},
		{"ShouldRefuseEntityWithoutAMark", func(_ *testing.T, _ *testEnv) {}, oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseMarkOfAnotherType", func(t *testing.T, e *testEnv) { e.setMarks(e.mark(t, testMarkType+"/2", time.Hour)) }, oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseMarkOfATypeWhichTheTrustAnchorDoesNotList", func(t *testing.T, e *testEnv) {
			e.a.SetClaim("trust_mark_issuers", nil)
			e.config.TrustMarks.AcceptUnlistedTypes = true
			e.setMarks(e.mark(t, testMarkType, time.Hour))
		}, oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseMarkOfAnotherEntity", func(t *testing.T, e *testEnv) {
			e.setMarks(testMark(t, e.f, e.a, testStranger, testMarkType, time.Hour))
		}, oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseMarkWhichTheEntityIssuesToItself", func(t *testing.T, e *testEnv) {
			e.setMarks(testMark(t, e.f, e.rp, testRP, testMarkType, time.Hour))
		}, oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseMarkWithoutAnExpiryWithoutAStatusClient", func(t *testing.T, e *testEnv) { e.setMarks(e.mark(t, testMarkType, 0)) }, oauth2.ErrInvalidTrustChain},
		{"ShouldAcceptMarkWithoutAnExpiryWhichIsActive", func(t *testing.T, e *testEnv) {
			e.config.TrustMarks.Status = testStatus{status: "active"}
			e.setMarks(e.mark(t, testMarkType, 0))
		}, nil},
		{"ShouldRefuseMarkWhichIsRevoked", func(t *testing.T, e *testEnv) {
			e.config.TrustMarks.Status = testStatus{status: "revoked"}
			e.setMarks(e.mark(t, testMarkType, 0))
		}, oauth2.ErrInvalidTrustChain},
		{"ShouldReportStatusWhichCouldNotBeObtainedAsTemporary", func(t *testing.T, e *testEnv) {
			e.config.TrustMarks.Status = testStatus{err: errors.New("no answer")}
			e.setMarks(e.mark(t, testMarkType, 0))
		}, oauth2.ErrTemporarilyUnavailable},
		{"ShouldAcceptMarkBesideOneWhoseStatusCouldNotBeObtained", func(t *testing.T, e *testEnv) {
			e.config.TrustMarks.Status = testStatus{err: errors.New("no answer")}
			e.setMarks(e.mark(t, testMarkType, 0), e.mark(t, testMarkType, time.Hour))
		}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTest(t, required)

			tc.setup(t, e)

			_, err := e.resolve(t)

			if tc.err != nil {
				requireRefused(t, err, tc.err)
				assert.Nil(t, e.record(t, testRP))
				assert.Equal(t, 0, e.policies())

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, e.record(t, testRP))
		})
	}

	t.Run("ShouldBoundRegistrationByTheRequiredMark", func(t *testing.T) {
		e := newTest(t, required)

		e.setMarks(e.mark(t, testMarkType, time.Minute))

		_, err := e.resolve(t)
		require.NoError(t, err)

		assert.True(t, e.record(t, testRP).ExpiresAt.Equal(e.f.Now().Add(time.Minute)))
	})

	t.Run("ShouldValidateRequiredTypeBeforeOthersWithinMaxTrustMarks", func(t *testing.T) {
		e := newTest(t, required, func(e *testEnv) { e.config.MaxTrustMarks = 1 })

		e.setMarks(e.mark(t, testMarkType+"/2", time.Hour), e.mark(t, testMarkType, time.Hour))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, []string{testMarkType}, e.markTypes())
	})

	t.Run("ShouldObtainTheTrustAnchorForATrustChainWithoutIt", func(t *testing.T) {
		e := newTest(t, required)

		e.setMarks(e.mark(t, testMarkType, time.Hour))

		_, err := e.resolveWith(t, e.rp.Chain(testA)[:2])
		require.NoError(t, err)
	})
}

func testPolicy(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	t.Run("ShouldCallItOnceWithTheMarksWhichValidated", func(t *testing.T) {
		e := newTest(t)

		e.setMarks(e.mark(t, testMarkType, time.Hour), testMark(t, e.f, e.rp, testRP, testMarkType, time.Hour))

		for range 3 {
			_, err := e.resolve(t)
			require.NoError(t, err)
		}

		assert.Equal(t, 1, e.policies())
		assert.Equal(t, []string{testMarkType}, e.markTypes())
		assert.Equal(t, testRP, e.chain.Subject)
	})

	t.Run("ShouldValidateAtMostMaxTrustMarks", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxTrustMarks = 2 })

		e.setMarks(e.mark(t, testMarkType, time.Hour), e.mark(t, testMarkType, 2*time.Hour), e.mark(t, testMarkType, 3*time.Hour))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.Len(t, e.markTypes(), 2)
	})

	t.Run("ShouldCountATrustMarkWhichIsRepeatedOnce", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxTrustMarks = 2 })

		repeated := e.mark(t, testMarkType, time.Hour)

		e.setMarks(repeated, repeated, repeated, e.mark(t, testMarkType+"/2", time.Hour))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, []string{testMarkType, testMarkType + "/2"}, e.markTypes())
	})

	t.Run("ShouldNotCallItWhenTheTrustChainIsNotValid", func(t *testing.T) {
		e := newTest(t)

		e.a.RemoveSubordinate(testRP)
		e.im.RemoveSubordinate(testRP)

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Equal(t, 0, e.policies())
	})

	testCases := []struct {
		name string
		have error
		want *oauth2.RFC6749Error
	}{
		{"ShouldRefuse", errors.New("no"), oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseNotFound", federation.ErrNotFound, oauth2.ErrInvalidTrustChain},
		{"ShouldRefuseRootNotFound", oauth2.ErrNotFound, oauth2.ErrInvalidTrustChain},
		{"ShouldReportTemporaryFailure", federation.ErrTemporarilyUnavailable.WithCause(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportRootTemporaryFailure", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportInvalidMetadata", federation.ErrInvalidMetadata, oauth2.ErrInvalidMetadata},
		{"ShouldReportServerError", federation.ErrServerError, oauth2.ErrServerError},
		{"ShouldReportDeadline", context.DeadlineExceeded, oauth2.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTest(t)

			e.refuse = tc.have

			_, err := e.resolve(t)
			requireRefused(t, err, tc.want)
			assert.Nil(t, e.record(t, testRP))
		})
	}

	t.Run("ShouldReportPanicAsAServerError", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) {
			e.config.Policy = func(context.Context, *federation.TrustChain, []*federation.TrustMark) error { panic("policy") }
		})

		for range 2 {
			_, err := e.resolve(t)
			requireRefused(t, err, oauth2.ErrServerError)
		}
	})
}

func TestResolveOutcomes(t *testing.T) {
	testCases := []struct {
		name    string
		status  int
		outcome func(t *testing.T, err error)
		refusal *oauth2.RFC6749Error
	}{
		{"ShouldReportNotFound", http.StatusNotFound, requireNotFound, oauth2.ErrInvalidTrustChain},
		{"ShouldReportGone", http.StatusGone, requireNotFound, oauth2.ErrInvalidTrustChain},
		{"ShouldReportForbidden", http.StatusForbidden, requireUndetermined, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequests", http.StatusTooManyRequests, requireUndetermined, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportUnavailable", http.StatusServiceUnavailable, requireUndetermined, oauth2.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)

			e.f.Fail(testHostRP, tc.status)

			_, err := e.resolve(t)
			tc.outcome(t, err)

			before := e.f.Requests("")

			_, err = e.resolve(t)
			tc.outcome(t, err)
			assert.Equal(t, 0, e.f.Requests("")-before)

			// A Trust Chain which is valid is not held back by the memory, and registers nothing by itself.
			//
			// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
			chain := e.rp.Chain(testA)

			_, err = e.resolveWith(t, chain)
			requireRefused(t, err, tc.refusal)
			assert.Equal(t, 1, e.f.Requests("")-before)
			assert.Nil(t, e.record(t, testRP))

			e.f.Fail(testHostRP, 0)
			e.f.SetNow(e.f.Now().Add(refusalLifespan))

			_, err = e.resolveWith(t, chain)
			require.NoError(t, err)

			_, err = e.resolve(t)
			require.NoError(t, err)
		})
	}

	t.Run("ShouldAskAgainAfterTheMemoryEnds", func(t *testing.T) {
		for status, lifespan := range map[int]time.Duration{http.StatusNotFound: absentLifespan, http.StatusServiceUnavailable: unavailableLifespan} {
			e := newTestEnv(t)

			e.f.Fail(testHostRP, status)

			_, err := e.resolve(t)
			require.Error(t, err)

			e.f.Fail(testHostRP, 0)
			e.f.SetNow(e.f.Now().Add(lifespan - time.Second))

			_, err = e.resolve(t)
			require.Error(t, err)

			e.f.SetNow(e.f.Now().Add(time.Second))

			_, err = e.resolve(t)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldRememberAnEntityWhichIsNotTrustedUntilTheEvidenceEnds", func(t *testing.T) {
		e := newTestEnv(t)

		e.f.AddEntity(testStranger)

		_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), testStranger)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		e.f.Fail("stranger.example", http.StatusServiceUnavailable)
		e.f.SetNow(e.f.Now().Add(evidenceLifespan - time.Second))

		_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), testStranger)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), testStranger)
		requireUndetermined(t, err)
	})

	t.Run("ShouldRememberTheRefusalOfAKnownEntity", func(t *testing.T) {
		e := newTestEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.refuse = errors.New("the reason of the operator")

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		want := oauth2.ErrorToDebugRFC6749Error(err).Error()
		requests, policies := e.f.Requests(""), e.policies()

		for range 3 {
			_, err = e.resolveWith(t, []string{"a.b.c"})
			requireRefused(t, err, oauth2.ErrInvalidTrustChain)
			assert.Equal(t, want, oauth2.ErrorToDebugRFC6749Error(err).Error())
		}

		assert.Equal(t, requests, e.f.Requests(""))
		assert.Equal(t, policies, e.policies())

		// The refusal is that of the Trust Anchor which was requested, and a valid Trust Chain is resolved.
		e.refuse = nil

		_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
		require.NoError(t, err)
		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

		e.f.SetNow(e.f.Now().Add(refusalLifespan))

		_, err = e.resolve(t)
		require.NoError(t, err)
	})

	t.Run("ShouldNotRememberTheRefusalOfARequestWithHints", func(t *testing.T) {
		e := newTestEnv(t)

		e.im.RemoveSubordinate(testRP)

		_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		e.refuse = errors.New("the reason of the operator")

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		e.refuse = nil

		_, err = e.resolve(t)
		require.NoError(t, err)

		// A Trust Chain of which the Entity Configuration is used, through the Trust Anchor of the next request.
		e.f.SetNow(e.f.Now().Add(2 * time.Hour))
		e.refuse = errors.New("the reason of the operator")

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		e.refuse = nil

		_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testA)), testRP)
		require.NoError(t, err)
	})

	t.Run("ShouldNotRememberATemporaryFailureOfAKnownEntity", func(t *testing.T) {
		for _, refuse := range []error{federation.ErrTemporarilyUnavailable, federation.ErrServerError} {
			e := newTestEnv(t)

			e.refuse = refuse

			_, err := e.resolve(t)
			require.Error(t, err)

			e.refuse = nil

			_, err = e.resolve(t)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldTakeAResponseWhichIsNotAValidEntityConfigurationAsEvidence", func(t *testing.T) {
		e := newTestEnv(t)

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }))

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
	})

	t.Run("ShouldReportIdentifierWhichIsNotAnEntityIdentifierAsNotFound", func(t *testing.T) {
		e := newTestEnv(t)

		for _, id := range []string{"", "rp", "http://rp.example", testRP + "?a=b", testRP + "#a"} {
			_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), id)
			requireNotFound(t, err)
		}

		assert.Equal(t, 0, e.f.Requests(""))
	})

	t.Run("ShouldRefuseWhenTheStorageFails", func(t *testing.T) {
		for _, operation := range []string{"get", "set", "count"} {
			e := newTestEnv(t)
			e.fault(operation, errors.Join(errors.New("the storage failed"), oauth2.ErrTemporarilyUnavailable))

			_, err := e.resolve(t)
			requireRefused(t, err, oauth2.ErrServerError)
		}
	})

	t.Run("ShouldKeepNoResultOfAResolutionWhichTimesOut", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.ResolutionTimeout = 50 * time.Millisecond })

		release := make(chan struct{})

		defer close(release)

		e.f.Handle(testHostRP, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))

		_, err := e.resolve(t)
		requireUndetermined(t, err)

		chain := e.rp.Chain(testA)

		_, err = e.resolveWith(t, chain)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)

		e.f.Handle(testHostRP, nil)
		e.f.SetNow(e.f.Now().Add(refusalLifespan))

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)
	})

	t.Run("ShouldNotWaitForAHookWhichIgnoresTheDeadline", func(t *testing.T) {
		release := make(chan struct{})

		e := newTestEnv(t, func(e *testEnv) {
			e.config.ResolutionTimeout = 200 * time.Millisecond
			e.config.Policy = func(context.Context, *federation.TrustChain, []*federation.TrustMark) error {
				<-release

				return nil
			}
		})

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)

		close(release)
	})

	t.Run("ShouldReportAHookWhichEndsItsGoroutineAsAServerError", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) {
			e.config.Policy = func(context.Context, *federation.TrustChain, []*federation.TrustMark) error {
				runtime.Goexit()

				return nil
			}
		})

		for _, chain := range [][]string{nil, e.rp.Chain(testA)} {
			client, err := e.resolveWith(t, chain)
			requireRefused(t, err, oauth2.ErrServerError)
			assert.Nil(t, client)
		}
	})

	t.Run("ShouldNotLetACallerBreakASharedResolution", func(t *testing.T) {
		e := newTestEnv(t)

		started, release := make(chan struct{}), make(chan struct{})

		configuration := e.rp.Configuration()

		var once sync.Once

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			once.Do(func() { close(started) })

			<-release

			testWriteStatement(rw, configuration)
		}))

		ctx, cancel := context.WithCancel(t.Context())

		gone := make(chan error, 1)

		go func() {
			_, err := e.resolver.ResolveOpenIDFederationClient(ctx, testRP)

			gone <- err
		}()

		<-started

		waiting := make(chan error, 1)

		go func() {
			_, err := e.resolver.ResolveOpenIDFederationClient(context.Background(), testRP)

			waiting <- err
		}()

		cancel()

		requireRefused(t, <-gone, oauth2.ErrTemporarilyUnavailable)

		close(release)

		require.NoError(t, <-waiting)
		assert.Equal(t, 1, e.f.Requests(testHostRP))
	})

	t.Run("ShouldNotShareAResolutionBetweenRequestsWithOtherHints", func(t *testing.T) {
		e := newTestEnv(t)

		started, release := make(chan struct{}, 2), make(chan struct{})

		configuration := e.rp.Configuration()

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			started <- struct{}{}

			<-release

			testWriteStatement(rw, configuration)
		}))

		// The RP has no Trust Chain to B, so the request with the peer Trust Chain is refused.
		e.im.RemoveSubordinate(testRP)

		peer, plain := make(chan error, 1), make(chan error, 1)

		go func() {
			_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(context.Background(), nil, e.op.Chain(testB)), testRP)

			peer <- err
		}()

		<-started

		go func() {
			_, err := e.resolver.ResolveOpenIDFederationClient(context.Background(), testRP)

			plain <- err
		}()

		<-started

		close(release)

		requireRefused(t, <-peer, oauth2.ErrInvalidTrustChain)
		require.NoError(t, <-plain)
		assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)
	})

	t.Run("ShouldNotDeleteARegistrationForARequestWhichChoosesTheTrustAnchor", func(t *testing.T) {
		e := newTestEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.im.RemoveSubordinate(testRP)

		_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.NotNil(t, e.record(t, testRP))
	})
}

func TestResolveRegistrationTypes(t *testing.T) {
	t.Run("ShouldReturnOnlyAStoredRegistrationWithoutAutomatic", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.types = []string{"explicit"} })

		_, err := e.resolve(t)
		requireNotFound(t, err)

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		requireUnregistered(t, err)

		e.explicit(t)

		for _, chain := range [][]string{nil, e.rp.Chain(testA)} {
			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, "explicit", client.(oauth2.OpenIDFederationClient).GetOpenIDFederationRegistrationType())
		}

		e.f.SetNow(e.f.Now().Add(time.Hour))

		_, err = e.resolve(t)
		requireUnregistered(t, err)
		assert.Equal(t, 0, e.f.Requests(""))
	})

	t.Run("ShouldNotAnswerThatTheEntityHasToRegisterWhenTheStorageFails", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) {
			e.types = []string{"explicit"}
			e.fault("get", errors.New("storage"))
		})

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrServerError)
	})

	t.Run("ShouldNotAnswerThatTheEntityHasToRegisterWhenItsHostIsNoLongerPermitted", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.types = []string{"explicit"} })

		e.explicit(t)

		e.config.AllowedDomainSuffixes = []string{"other.example"}
		e.renew(t)

		for _, chain := range [][]string{nil, e.rp.Chain(testA)} {
			_, err := e.resolveWith(t, chain)
			require.True(t, oauth2.IsOutermostError(err, oauth2.ErrInvalidClient), "%v", err)
			assert.NotErrorIs(t, err, oauth2.ErrNotFound)
			assert.Equal(t, hintEntity, oauth2.ErrorToRFC6749Error(err).HintField)
		}

		_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), testStranger)
		requireNotFound(t, err)
	})

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, e *testEnv)
		types any
		err   func(t *testing.T, err error)

		// requests is the number of requests for the Entity Configuration of two lookups.
		requests int
	}{
		{"ShouldAnswerThatAnEntityWhichIsNotAutomaticHasToRegister", nil, []string{"explicit"}, requireUnregistered, 1},
		{"ShouldAnswerThatAnEntityWhoseTrustAnchorIsNoLongerTrustedHasToRegister", func(t *testing.T, e *testEnv) {
			record := e.record(t, testRP)
			record.TrustAnchor, record.ExpiresAt = testStranger, e.f.Now().Add(time.Hour)
			require.NoError(t, e.put(t.Context(), record))
		}, []string{"explicit"}, requireUnregistered, 1},
		{"ShouldRefuseAnEntityWhichPublishesNothing", func(_ *testing.T, e *testEnv) {
			e.f.Fail(testHostRP, http.StatusNotFound)
			e.rp.SetAuthorityHints(testStranger)
		}, nil, func(t *testing.T, err error) { requireRefused(t, err, oauth2.ErrInvalidTrustChain) }, 1},
		{"ShouldReportAnOutageOfAnEntityWhichIsNotAutomatic", func(_ *testing.T, e *testEnv) {
			e.f.Fail(testHostRP, http.StatusServiceUnavailable)
		}, []string{"explicit"}, func(t *testing.T, err error) { requireRefused(t, err, oauth2.ErrTemporarilyUnavailable) }, 2},
		{"ShouldReportAnOutageOfTheSuperiorsOfAnEntityWhichIsNotAutomatic", func(_ *testing.T, e *testEnv) {
			e.f.Fail(testHostA, http.StatusServiceUnavailable)
			e.f.Fail(testHostIM, http.StatusServiceUnavailable)
		}, []string{"explicit"}, func(t *testing.T, err error) { requireRefused(t, err, oauth2.ErrTemporarilyUnavailable) }, 2},
		{"ShouldRefuseOtherMetadataAsBefore", func(_ *testing.T, e *testEnv) {
			e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})
		}, nil, func(t *testing.T, err error) { requireRefused(t, err, oauth2.ErrInvalidMetadata) }, 1},
		{"ShouldRefuseAnEntityWithoutARegistrationAsBefore", func(t *testing.T, e *testEnv) {
			require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))
		}, []string{"explicit"}, func(t *testing.T, err error) { requireRefused(t, err, oauth2.ErrInvalidMetadata) }, 1},
		{"ShouldRefuseAnEntityWhichCanNotRegisterAsBefore", func(_ *testing.T, e *testEnv) {
			e.provider.OpenIDFederationClientRegistrationTypes = []string{"automatic"}
		}, []string{"explicit"}, func(t *testing.T, err error) { requireRefused(t, err, oauth2.ErrInvalidMetadata) }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, supplied := range []bool{false, true} {
				e := newTestEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })

				e.explicit(t)

				if tc.types != nil {
					e.setMetadata(map[string]any{"client_registration_types": tc.types})
				}

				e.f.SetNow(e.f.Now().Add(time.Hour))

				if tc.setup != nil {
					tc.setup(t, e)
				}

				var chain []string

				if supplied {
					chain = e.rp.Chain(testA)
				}

				before := e.f.Requests(testHostRP)

				for range 2 {
					_, err := e.resolveWith(t, chain)
					tc.err(t, err)
				}

				if !supplied {
					assert.Equal(t, tc.requests, e.f.Requests(testHostRP)-before)
				}
			}
		})
	}

	t.Run("ShouldNotReplaceAnExplicitRegistration", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.types = []string{"explicit", "automatic"} })

		e.explicit(t)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		client, err := e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
		assert.Equal(t, "explicit", client.(oauth2.OpenIDFederationClient).GetOpenIDFederationRegistrationType())

		chain, err := e.config.Chains.ValidateTrustChain(e.rp.Chain(testA))
		require.NoError(t, err)

		registration, err := e.resolver.register(t.Context(), &admission{chain: chain, registrationType: "automatic", methods: DefaultTokenEndpointAuthMethods})
		require.NoError(t, err)
		assert.Equal(t, "explicit", registration.RegistrationType)
		assert.Equal(t, "explicit", e.record(t, testRP).RegistrationType)
	})

	t.Run("ShouldIgnoreAndReplaceARegistrationOfATypeWhichIsNotConfigured", func(t *testing.T) {
		e := newTestEnv(t)

		e.explicit(t)

		e.f.Fail(testHostRP, http.StatusNotFound)

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		e.f.SetNow(e.f.Now().Add(refusalLifespan))
		e.f.Fail(testHostRP, 0)

		client, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, "automatic", client.(oauth2.OpenIDFederationClient).GetOpenIDFederationRegistrationType())
		assert.Equal(t, "automatic", e.record(t, testRP).RegistrationType)
	})

	t.Run("ShouldNotReplaceALaterRegistration", func(t *testing.T) {
		e := newTestEnv(t)

		older, err := e.config.Chains.ValidateTrustChain(e.rp.Chain(testA))
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err = e.resolve(t)
		require.NoError(t, err)

		stored := e.record(t, testRP)

		_, err = e.resolver.register(t.Context(), &admission{chain: older, registrationType: "automatic", methods: DefaultTokenEndpointAuthMethods})
		require.NoError(t, err)
		assert.Equal(t, stored, e.record(t, testRP))
	})

	t.Run("ShouldRefuseRegistrationTypeWhichIsNotKnown", func(t *testing.T) {
		e := newTestEnv(t)

		chain, err := e.config.Chains.ValidateTrustChain(e.rp.Chain(testA))
		require.NoError(t, err)

		_, err = e.resolver.register(t.Context(), &admission{chain: chain, registrationType: "other", methods: DefaultTokenEndpointAuthMethods})
		requireRefused(t, err, oauth2.ErrServerError)

		_, err = e.resolver.register(t.Context(), &admission{chain: nil, registrationType: "automatic", methods: DefaultTokenEndpointAuthMethods})
		requireRefused(t, err, oauth2.ErrServerError)
	})
}

// TestGetClient resolves by oauth2.GetClient itself, with Client ID Metadata Documents enabled beside OpenID
// Federation.
func TestGetClient(t *testing.T) {
	setup := func(t *testing.T, mutate ...func(e *testEnv)) (e *testEnv, document func(host string)) {
		e = newTestEnv(t, mutate...)

		documents, err := cimd.NewResolver(cimd.Config{Storage: storage.NewMemoryStore(), HTTPClient: e.f.HTTPClient(), Validators: []oauth2.ClientRegistrationValidator{}})
		require.NoError(t, err)

		e.provider.ClientIDMetadataDocumentResolver = documents
		e.provider.OpenIDFederationClientResolver = e.resolver

		return e, func(host string) {
			e.f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/client" {
					rw.WriteHeader(http.StatusNotFound)

					return
				}

				rw.Header().Set("Content-Type", "application/json")

				_ = json.NewEncoder(rw).Encode(map[string]any{"client_id": "https://" + host + "/client", "redirect_uris": []string{"https://" + host + "/callback"}})
			}))
		}
	}

	isDocument := func(client oauth2.Client) bool {
		c, ok := client.(oauth2.ClientIDMetadataDocumentClient)

		return ok && c.IsClientIDMetadataDocumentClient()
	}

	t.Run("ShouldReturnFederationClient", func(t *testing.T) {
		e, _ := setup(t)

		client, err := oauth2.GetClient(t.Context(), e.provider, e.store, testRP)
		require.NoError(t, err)
		assert.IsType(t, &Client{}, client)
	})

	t.Run("ShouldReturnDocumentClientWithOneFederationRequestInTheMemory", func(t *testing.T) {
		e, document := setup(t)

		document("client.example")

		for range 3 {
			client, err := oauth2.GetClient(t.Context(), e.provider, e.store, "https://client.example/client")
			require.NoError(t, err)
			assert.True(t, isDocument(client))
		}

		assert.Equal(t, 2, e.f.Requests("client.example"))
	})

	t.Run("ShouldReturnDocumentClientWhenTheEntityConfigurationIsUnavailable", func(t *testing.T) {
		e, document := setup(t)

		document("client.example")

		e.f.FailEndpoint("https://client.example/client/.well-known/openid-federation", http.StatusForbidden)

		client, err := oauth2.GetClient(t.Context(), e.provider, e.store, "https://client.example/client")
		require.NoError(t, err)
		assert.True(t, isDocument(client))
	})

	t.Run("ShouldNotReturnDocumentClientOfAnEntityWhichIsNotTrusted", func(t *testing.T) {
		e, document := setup(t)

		const id = "https://client.example/client"

		e.f.AddEntity(id)

		_, err := oauth2.GetClient(t.Context(), e.provider, e.store, id)
		require.ErrorIs(t, err, oauth2.ErrInvalidTrustChain)

		// The entity stops answering as an entity and publishes a document.
		document("client.example")

		for range 2 {
			_, err = oauth2.GetClient(t.Context(), e.provider, e.store, id)
			require.ErrorIs(t, err, oauth2.ErrInvalidTrustChain)

			e.f.SetNow(e.f.Now().Add(refusalLifespan))
		}

		e.f.FailEndpoint(id+"/.well-known/openid-federation", http.StatusServiceUnavailable)

		_, err = oauth2.GetClient(t.Context(), e.provider, e.store, id)
		require.ErrorIs(t, err, oauth2.ErrTemporarilyUnavailable)
	})

	// The identifier is resolved by its document for this lookup, and as a Federation Entity afterwards.
	t.Run("ShouldReturnDocumentClientWhenTheResolutionsAreOccupied", func(t *testing.T) {
		e, document := setup(t)

		const id = "https://client.example/client"

		document("client.example")

		release := e.occupy(t)

		client, err := oauth2.GetClient(t.Context(), e.provider, e.store, id)
		require.NoError(t, err)
		assert.True(t, isDocument(client))
		assert.Equal(t, 1, e.f.Requests("client.example"))

		// An identifier without a document has the error of the limit.
		_, err = oauth2.GetClient(t.Context(), e.provider, e.store, testRP)
		assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable))

		release()

		client, err = oauth2.GetClient(t.Context(), e.provider, e.store, testRP)
		require.NoError(t, err)
		assert.IsType(t, &Client{}, client)
	})

	t.Run("ShouldReturnDocumentClientOfADomainWithTheMostRegistrations", func(t *testing.T) {
		e, document := setup(t, func(e *testEnv) { e.config.MaxRegistrationsPerDomain = 1 })

		document("client.rp.example")

		_, err := oauth2.GetClient(t.Context(), e.provider, e.store, testRP)
		require.NoError(t, err)

		client, err := oauth2.GetClient(t.Context(), e.provider, e.store, "https://client.rp.example/client")
		require.NoError(t, err)
		assert.True(t, isDocument(client))
		assert.Equal(t, 1, e.f.Requests("client.rp.example"))
	})

	t.Run("ShouldNotReturnDocumentClientOfAnEntityWhenTheResolutionsAreOccupied", func(t *testing.T) {
		e, document := setup(t)

		const id = "https://client.example/client"

		e.f.AddEntity(id)

		_, err := oauth2.GetClient(t.Context(), e.provider, e.store, id)
		require.ErrorIs(t, err, oauth2.ErrInvalidTrustChain)

		document("client.example")

		e.f.SetNow(e.f.Now().Add(refusalLifespan))

		defer e.occupy(t)()

		_, err = oauth2.GetClient(t.Context(), e.provider, e.store, id)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
	})

	// The entity registered explicitly and publishes a document. It would be a client without a Trust Chain.
	t.Run("ShouldNotReturnDocumentClientOfAnExplicitRegistrationWhichExpired", func(t *testing.T) {
		for _, types := range [][]string{{"explicit"}, {"automatic", "explicit"}} {
			e, document := setup(t, func(e *testEnv) { e.types = types })

			const id = "https://client.example/client"

			entity := e.f.AddEntity(id, testA)
			entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(map[string]any{"client_registration_types": []string{"explicit"}})})

			require.NoError(t, e.store.SetOpenIDFederationRegistration(t.Context(), &oauth2.OpenIDFederationRegistration{ID: id, RegistrationType: "explicit", TrustAnchor: testA, ExpiresAt: e.f.Now()}))

			if len(types) == 1 {
				document("client.example")
			}

			_, err := oauth2.GetClient(t.Context(), e.provider, e.store, id)
			requireUnregistered(t, err)
		}
	})

	t.Run("ShouldReturnTheTemporaryErrorWhenNothingIsFound", func(t *testing.T) {
		e, _ := setup(t)

		e.provider.ClientIDMetadataDocumentResolver = nil

		e.f.Fail("down.example", http.StatusServiceUnavailable)

		_, err := oauth2.GetClient(t.Context(), e.provider, e.store, "https://down.example")
		assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable))

		_, err = oauth2.GetClient(t.Context(), e.provider, e.store, testStranger)
		assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrNotFound))
	})
}

func TestToRFC6749(t *testing.T) {
	testCases := []struct {
		have error
		want *oauth2.RFC6749Error
	}{
		{federation.ErrNotFound, oauth2.ErrNotFound},
		{federation.ErrInvalidRequest, oauth2.ErrNotFound},
		{federation.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{federation.ErrInvalidTrustChain, oauth2.ErrInvalidTrustChain},
		{federation.ErrInvalidTrustAnchor, oauth2.ErrInvalidTrustAnchor},
		{federation.ErrInvalidMetadata, oauth2.ErrInvalidMetadata},
		{federation.ErrServerError, oauth2.ErrServerError},
		{federation.ErrInvalidClient, oauth2.ErrServerError},
		{federation.ErrInvalidIssuer, oauth2.ErrServerError},
		{federation.ErrInvalidSubject, oauth2.ErrServerError},
		{federation.ErrUnsupportedParameter, oauth2.ErrServerError},
		{context.Canceled, oauth2.ErrTemporarilyUnavailable},
		{context.DeadlineExceeded, oauth2.ErrTemporarilyUnavailable},
		{errors.New("other"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.have.Error(), func(t *testing.T) {
			err := toRFC6749(fmt.Errorf("wrapped: %w", tc.have))

			assert.True(t, oauth2.IsOutermostError(err, tc.want), "%v", err)
			assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), tc.have.Error())

			if tc.want == oauth2.ErrNotFound || tc.want == oauth2.ErrTemporarilyUnavailable {
				var e *federation.Error

				assert.NotErrorAs(t, err, &e)
				assert.NotErrorIs(t, err, context.Canceled)
				assert.NotErrorIs(t, err, context.DeadlineExceeded)
			}
		})
	}

	assert.NoError(t, toRFC6749(nil))
}

func TestResolverReservedIdentifiers(t *testing.T) {
	e := newTestEnv(t)

	e.provider.OpenIDFederationClientResolver = e.resolver

	require.Empty(t, e.provider.OpenIDFederationReservedIdentifiers)
	assert.Equal(t, []string{testA, testB}, e.resolver.GetOpenIDFederationReservedIdentifiers(t.Context()))

	for _, id := range []string{testA, testB, testB + "/"} {
		_, err := oauth2.GetClient(t.Context(), e.provider, storage.NewMemoryStore(), id)
		requireRefused(t, err, oauth2.ErrInvalidClient)
	}

	assert.Equal(t, 0, e.f.Requests(""))

	_, err := oauth2.GetClient(t.Context(), e.provider, storage.NewMemoryStore(), testRP)
	require.NoError(t, err)
}

func TestNewResolver(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(c *Config)
		err    string
	}{
		{"ShouldAccept", func(*Config) {}, ""},
		{"ShouldAcceptNoneResponseType", func(c *Config) { c.ResponseTypes = []string{"none", "code"} }, ""},
		{"ShouldRequireStorage", func(c *Config) { c.Storage = nil }, "storage"},
		{"ShouldRequireChains", func(c *Config) { c.Chains = nil }, "chain resolver"},
		{"ShouldRequireChainsWhichWereMade", func(c *Config) { c.Chains = &federation.ChainResolver{} }, "chain resolver"},
		{"ShouldRequireIssuer", func(c *Config) { c.Issuer = "" }, "issuer"},
		{"ShouldRequireIssuerWhichIsAnEntityIdentifier", func(c *Config) { c.Issuer = "http://op.example" }, "issuer"},
		{"ShouldRequireValidatorConfigOrValidators", func(c *Config) { c.ValidatorConfig = nil }, "validator"},
		{"ShouldRequireRegistrationTypes", func(c *Config) {
			c.ValidatorConfig, c.Validators = nil, []oauth2.ClientRegistrationValidator{}
		}, "registration types"},
		{"ShouldRequireTrustMarksForRequiredTrustMarks", func(c *Config) { c.TrustMarks, c.RequiredTrustMarks = nil, []string{testMarkType} }, "Trust Mark"},
		{"ShouldAcceptNoHTTPClient", func(c *Config) { c.HTTPClient = nil }, ""},
		{"ShouldRefuseHTTPClientWithoutAnHTTPClient", func(c *Config) { c.HTTPClient = &retryablehttp.Client{} }, "the HTTP client is refused"},
		{"ShouldRefuseHTTPClientWithoutATransport", func(c *Config) { c.HTTPClient = &retryablehttp.Client{HTTPClient: &http.Client{}} }, "no Transport"},
		{"ShouldRefuseHTTPClientWithAProxy", func(c *Config) {
			c.HTTPClient = &retryablehttp.Client{HTTPClient: &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: (&net.Dialer{}).DialContext}}}
		}, "Proxy"},
		{"ShouldRefuseHTTPClientWhichDialsEveryAddress", func(c *Config) {
			c.HTTPClient = &retryablehttp.Client{HTTPClient: &http.Client{Transport: &http.Transport{}}}
		}, "DialContext"},
		{"ShouldRefuseSecret", func(c *Config) { c.TokenEndpointAuthMethods = []string{"client_secret_basic"} }, "client_secret_basic"},
		{"ShouldRefusePublicClient", func(c *Config) { c.TokenEndpointAuthMethods = []string{"private_key_jwt", "none"} }, "none"},
		{"ShouldRefuseCertificateAuthorityMutualTLS", func(c *Config) { c.TokenEndpointAuthMethods = []string{"tls_client_auth"} }, "tls_client_auth"},
		{"ShouldRefuseImplicitGrant", func(c *Config) { c.GrantTypes = []string{"authorization_code", "implicit"} }, "implicit"},
		{"ShouldRefuseImplicitResponseType", func(c *Config) { c.ResponseTypes = []string{"code id_token"} }, "code id_token"},
		{"ShouldRefuseNoneResponseTypeWithAnotherOne", func(c *Config) { c.ResponseTypes = []string{"code none"} }, "code none"},
		{"ShouldRefuseRepeatedResponseType", func(c *Config) { c.ResponseTypes = []string{"code code"} }, "code code"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)

			config := e.config

			tc.mutate(&config)

			resolver, err := NewResolver(config)

			if tc.err == "" {
				require.NoError(t, err)
				assert.NotNil(t, resolver)

				return
			}

			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, resolver)
		})
	}
}

type testStore interface {
	oauth2.ClientGetter
	oauth2.OpenIDFederationStorage
}

// testEnv is a federation of two Trust Anchors. A is the superior of the RP and of the OP. B is above IM, which is
// also the superior of both, so that the Trust Chain to A is the shorter one.
type testEnv struct {
	f                *federationtest.Federation
	a, b, im, op, rp *federationtest.Entity
	store            testStore
	faults           map[string]error
	guard            sync.Mutex
	types            []string
	config           Config
	provider         *oauth2.Config
	resolver         *Resolver
	key              jose.JSONWebKey
	onlyA            *federation.ChainResolver

	mu     sync.Mutex
	calls  int
	chain  *federation.TrustChain
	marks  []*federation.TrustMark
	refuse error
	hook   func(chain *federation.TrustChain)
}

func newTestEnv(t *testing.T, mutate ...func(e *testEnv)) (e *testEnv) {
	t.Helper()

	e = &testEnv{f: federationtest.New(t), store: storage.NewMemoryStore(), faults: map[string]error{}, types: []string{"automatic"}}

	e.a, e.b = e.f.AddEntity(testA), e.f.AddEntity(testB)
	e.im = e.f.AddEntity(testIM, testB)
	e.op, e.rp = e.f.AddEntity(testOP, testA, testIM), e.f.AddEntity(testRP, testA, testIM)
	e.f.AddEntity(testLeaf, testA)

	e.a.SetClaim("trust_mark_issuers", map[string][]string{testMarkType: {testA}, testMarkType + "/2": {testA}})

	e.key = testKey(t, "rp", "sig")
	e.setMetadata(nil)

	e.provider = newTestProvider()

	chains := e.chains(t, e.a, e.b)

	e.config = Config{
		Chains:          chains,
		Issuer:          testOP,
		HTTPClient:      e.f.HTTPClient(),
		TrustMarks:      &federation.TrustMarkValidator{Chains: chains},
		ValidatorConfig: e.provider,
		Policy: func(_ context.Context, chain *federation.TrustChain, marks []*federation.TrustMark) error {
			e.mu.Lock()
			defer e.mu.Unlock()

			e.calls++
			e.chain, e.marks = chain, marks

			if e.hook != nil {
				e.hook(chain)
			}

			return e.refuse
		},
	}

	for _, m := range mutate {
		m(e)
	}

	e.provider.OpenIDFederationClientRegistrationTypes = e.types

	e.config.Storage = &faultyStorage{OpenIDFederationStorage: e.store, faults: e.faults, guard: &e.guard}

	var err error

	e.resolver, err = NewResolver(e.config)
	require.NoError(t, err)

	return e
}

func newTestProvider() (config *oauth2.Config) {
	config = &oauth2.Config{Issuer: testOP, MTLSEnabled: true}

	explicit := &hoauth2.AuthorizeExplicitGrantHandler{}

	config.AuthorizeEndpointHandlers.Append(explicit)
	config.AuthorizeEndpointHandlers.Append(&hoauth2.AuthorizeImplicitGrantTypeHandler{})
	config.AuthorizeEndpointHandlers.Append(&hoauth2.NoneResponseTypeHandler{})
	config.TokenEndpointHandlers.Append(explicit)
	config.TokenEndpointHandlers.Append(&hoauth2.ClientCredentialsGrantHandler{})
	config.TokenEndpointHandlers.Append(&hoauth2.RefreshTokenGrantHandler{})
	config.TokenEndpointHandlers.Append(&rfc8693.TokenExchangeGrantHandler{})
	config.TokenEndpointHandlers.Append(&rfc7523.Handler{})

	return config
}

func (e *testEnv) chains(t *testing.T, anchors ...*federationtest.Entity) (chains *federation.ChainResolver) {
	t.Helper()

	config := federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: e.f.HTTPClient()}, Options: e.f.Options()}

	for _, anchor := range anchors {
		config.TrustAnchors = append(config.TrustAnchors, anchor.TrustAnchor())
	}

	chains, err := federation.NewChainResolver(config)
	require.NoError(t, err)

	return chains
}

func (e *testEnv) metadata(overrides map[string]any) (metadata map[string]any) {
	metadata = map[string]any{
		"redirect_uris":              []string{testCallback},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks":                       map[string]any{"keys": []any{e.key}},
	}

	for name, value := range overrides {
		if value == nil {
			delete(metadata, name)
		} else {
			metadata[name] = value
		}
	}

	return metadata
}

func (e *testEnv) setMetadata(overrides map[string]any) {
	e.rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(overrides)})
}

func (e *testEnv) fault(operation string, err error) {
	e.guard.Lock()
	defer e.guard.Unlock()

	e.faults[operation] = err
}

func (e *testEnv) resolve(t *testing.T) (client oauth2.Client, err error) {
	t.Helper()

	return e.resolver.ResolveOpenIDFederationClient(t.Context(), testRP)
}

func (e *testEnv) resolveWith(t *testing.T, chain []string) (client oauth2.Client, err error) {
	t.Helper()

	return e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), testRP)
}

func (e *testEnv) record(t *testing.T, id string) (record *oauth2.OpenIDFederationRegistration) {
	t.Helper()

	record, err := e.store.GetOpenIDFederationRegistration(t.Context(), id)
	if errors.Is(err, oauth2.ErrNotFound) {
		return nil
	}

	require.NoError(t, err)

	return record
}

// put stores the registration in place of what is stored.
func (e *testEnv) put(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (err error) {
	stored, err := e.store.GetOpenIDFederationRegistration(ctx, registration.ID)
	if err != nil && !errors.Is(err, oauth2.ErrNotFound) {
		return err
	}

	replacement := *registration

	replacement.Version = 0

	if stored != nil {
		replacement.Version = stored.Version
	}

	return e.store.SetOpenIDFederationRegistration(ctx, &replacement)
}

// explicit stores an explicit registration of the RP, whose redirect URI is that of no Trust Chain.
func (e *testEnv) explicit(t *testing.T) {
	t.Helper()

	chain, err := e.config.Chains.ValidateTrustChain(e.rp.Chain(testA))
	require.NoError(t, err)

	_, err = e.resolver.register(t.Context(), &admission{chain: chain, registrationType: "explicit", methods: DefaultTokenEndpointAuthMethods})
	require.NoError(t, err)
}

// occupy takes every resolution which an identifier without evidence may use, until release is called.
func (e *testEnv) occupy(t *testing.T) (release func()) {
	t.Helper()

	var domains []string

	for i := 0; ; i++ {
		domain := fmt.Sprintf("occupied%d.example", i)

		if reached := e.resolver.limits.acquire(domain, tierUnknown, e.f.Now()); reached != "" {
			return func() {
				for _, domain := range domains {
					e.resolver.limits.release(domain)
				}
			}
		}

		domains = append(domains, domain)
	}
}

func (e *testEnv) policies() (calls int) {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.calls
}

func (e *testEnv) markTypes() (types []string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, mark := range e.marks {
		types = append(types, mark.Type)
	}

	return types
}

func (e *testEnv) mark(t *testing.T, markType string, lifespan time.Duration) (compact string) {
	t.Helper()

	return testMark(t, e.f, e.a, testRP, markType, lifespan)
}

func (e *testEnv) setMarks(marks ...string) {
	entries := make([]any, len(marks))

	for i, compact := range marks {
		mark, err := federation.ParseTrustMark(compact, nil)
		if err != nil {
			panic(err)
		}

		entries[i] = map[string]any{"trust_mark_type": mark.Type, "trust_mark": compact}
	}

	e.rp.SetClaim("trust_marks", entries)
}

func testMark(t *testing.T, f *federationtest.Federation, issuer *federationtest.Entity, subject, markType string, lifespan time.Duration) (compact string) {
	t.Helper()

	mark := &federation.TrustMark{Issuer: issuer.ID(), Subject: subject, Type: markType, IssuedAt: f.Now().Unix()}

	if lifespan != 0 {
		mark.ExpiresAt = f.Now().Add(lifespan).Unix()
	}

	compact, err := federation.SignTrustMark(t.Context(), issuer.Signer(), mark, "", f.Options())
	require.NoError(t, err)

	return compact
}

type testStatus struct {
	status string
	err    error
}

func (s testStatus) TrustMarkStatus(context.Context, *federation.TrustChain, string, *federation.Options) (status string, err error) {
	return s.status, s.err
}

func testKey(t *testing.T, kid, use string) (key jose.JSONWebKey) {
	t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return jose.JSONWebKey{Key: private.Public(), KeyID: kid, Use: use}
}

func testCertifiedKey(t *testing.T, kid string) (key jose.JSONWebKey) {
	t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: kid}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return jose.JSONWebKey{Key: private.Public(), KeyID: kid, Use: "sig", Certificates: []*x509.Certificate{certificate}}
}

func testWriteStatement(rw http.ResponseWriter, compact string) {
	rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

	_, _ = rw.Write([]byte(compact))
}

// faultyStorage returns the error of an operation when one is set.
type faultyStorage struct {
	oauth2.OpenIDFederationStorage

	faults  map[string]error
	guard   *sync.Mutex
	gets    atomic.Int64
	counts  atomic.Int64
	deletes atomic.Int64
}

func (s *faultyStorage) GetOpenIDFederationRegistration(ctx context.Context, id string) (registration *oauth2.OpenIDFederationRegistration, err error) {
	s.gets.Add(1)

	if err = s.fault("get"); err != nil {
		return nil, err
	}

	return s.OpenIDFederationStorage.GetOpenIDFederationRegistration(ctx, id)
}

func (s *faultyStorage) SetOpenIDFederationRegistration(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (err error) {
	if err = s.fault("set"); err != nil {
		return err
	}

	return s.OpenIDFederationStorage.SetOpenIDFederationRegistration(ctx, registration)
}

func (s *faultyStorage) CountOpenIDFederationRegistrations(ctx context.Context, domain string) (count int, err error) {
	s.counts.Add(1)

	if err = s.fault("count"); err != nil {
		return 0, err
	}

	return s.OpenIDFederationStorage.CountOpenIDFederationRegistrations(ctx, domain)
}

func (s *faultyStorage) DeleteOpenIDFederationRegistration(ctx context.Context, id string) (err error) {
	s.deletes.Add(1)

	if err = s.fault("delete"); err != nil {
		return err
	}

	return s.OpenIDFederationStorage.DeleteOpenIDFederationRegistration(ctx, id)
}

func (s *faultyStorage) DeleteExpiredOpenIDFederationRegistrations(ctx context.Context, before time.Time) (err error) {
	if err = s.fault("prune"); err != nil {
		return err
	}

	return s.OpenIDFederationStorage.DeleteExpiredOpenIDFederationRegistrations(ctx, before)
}

func (s *faultyStorage) fault(operation string) (err error) {
	s.guard.Lock()
	defer s.guard.Unlock()

	return s.faults[operation]
}

// requireNotFound requires the outcome of the contract of oauth2.OpenIDFederationClientResolver for which GetClient
// goes on to another kind of client.
func requireNotFound(t *testing.T, err error) {
	t.Helper()

	require.Error(t, err)
	require.True(t, oauth2.IsOutermostError(err, oauth2.ErrNotFound), "%v", oauth2.ErrorToDebugRFC6749Error(err))

	for _, not := range []error{oauth2.ErrInvalidTrustChain, oauth2.ErrInvalidTrustAnchor, oauth2.ErrInvalidMetadata, oauth2.ErrTemporarilyUnavailable, context.Canceled, context.DeadlineExceeded} {
		require.NotErrorIs(t, err, not)
	}

	requireNoFederationError(t, err)
}

func requireUndetermined(t *testing.T, err error) {
	t.Helper()

	require.Error(t, err)
	require.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", oauth2.ErrorToDebugRFC6749Error(err))
	require.ErrorIs(t, err, oauth2.ErrNotFound)

	for _, not := range []error{oauth2.ErrInvalidTrustChain, oauth2.ErrInvalidTrustAnchor, oauth2.ErrInvalidMetadata} {
		require.NotErrorIs(t, err, not)
	}

	requireNoFederationError(t, err)
}

// requireUnregistered requires the error for an entity which has to register by an explicit request.
func requireUnregistered(t *testing.T, err error) {
	t.Helper()

	requireRefused(t, err, oauth2.ErrInvalidClient)
	requireNoFederationError(t, err)

	for _, other := range []error{oauth2.ErrNotFound, oauth2.ErrTemporarilyUnavailable, oauth2.ErrInvalidTrustChain, oauth2.ErrInvalidTrustAnchor, oauth2.ErrInvalidMetadata} {
		require.NotErrorIs(t, err, other)
	}

	rfc, _ := oauth2.AsRFC6749Error(err)
	require.Contains(t, rfc.HintField, "register again")
}

// refuseProvider makes the metadata policy of the Trust Anchor refuse the metadata of the OP.
func (e *testEnv) refuseProvider() {
	e.op.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testOP}})
	e.a.SetPolicyFor(testOP, federation.MetadataPolicy{federation.EntityTypeOpenIDProvider: {"issuer": {"one_of": json.RawMessage(`["https://op2.example"]`)}}})
}

func requireRefused(t *testing.T, err error, want *oauth2.RFC6749Error) {
	t.Helper()

	require.Error(t, err)
	require.True(t, oauth2.IsOutermostError(err, want), "%v", oauth2.ErrorToDebugRFC6749Error(err))

	if want == oauth2.ErrTemporarilyUnavailable {
		require.NotErrorIs(t, err, oauth2.ErrNotFound)
	}
}

func requireNoFederationError(t *testing.T, err error) {
	t.Helper()

	var e *federation.Error

	require.NotErrorAs(t, err, &e)
}
