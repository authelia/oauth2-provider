// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
)

func TestRefresh(t *testing.T) {
	t.Run("ShouldPublishTheMetadataTheHintsAndTheTrustMarksWhichChanged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}}, hints: []string{testIntermediateID}}

			config, signer := testPlainConfig(t)
			config.AuthorityHints, config.Metadata, config.TrustMarks = source.Hints, source.Metadata, source.Marks

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			mark := testMarkAt(t, time.Now(), signer, testLeafID, testMarkType, time.Hour)

			source.mu.Lock()
			source.metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "Renamed"}}
			source.hints = []string{testOtherID}
			source.marks = []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}
			source.mu.Unlock()

			time.Sleep(time.Second)

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)
			require.Equal(t, first, compact)

			require.NoError(t, e.Refresh(t.Context()))

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, nil)
			require.NoError(t, err)

			assert.Equal(t, "Renamed", statement.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_name"])
			assert.Equal(t, []string{testOtherID}, statement.AuthorityHints)
			assert.Equal(t, []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}, statement.TrustMarks)

			code, body, control := testServe(t, e)

			assert.Equal(t, http.StatusOK, code)
			assert.Equal(t, compact, body)
			assert.Equal(t, "max-age=360", control)
		})
	})

	t.Run("ShouldReturnTheErrorOfTheBuildAndServeWhatWasServed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source, reported := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}, &testErrors{}

			config, _ := testPlainConfig(t)
			config.Metadata, config.OnError = source.Metadata, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			source.Fail(errors.New(testCause))

			err = e.Refresh(t.Context())

			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, testCause)

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)
			assert.Equal(t, first, compact)

			synctest.Wait()

			assert.Len(t, reported.Wait(t, 1), 1)

			source.Fail(nil)

			calls := source.Calls()

			require.NoError(t, e.Refresh(t.Context()))

			assert.Equal(t, calls+1, source.Calls())
			assert.Len(t, reported.Wait(t, 1), 1)
		})
	})

	t.Run("ShouldRefuseTheRuleWhichIsBroken", func(t *testing.T) {
		source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}

		config, _ := testPlainConfig(t)
		config.Metadata = source.Metadata

		e, err := entity.New(config)
		require.NoError(t, err)

		source.mu.Lock()
		source.metadata = federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testOtherID}}
		source.mu.Unlock()

		assert.ErrorContains(t, e.Refresh(t.Context()), "'issuer'")
	})

	t.Run("ShouldBuildOnceMoreForTheCallsDuringABuild", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var (
				calls atomic.Int64
				held  atomic.Bool
			)

			release := make(chan struct{})

			config, _ := testPlainConfig(t)
			config.Metadata = func(context.Context) (federation.Metadata, error) {
				if calls.Add(1); held.Load() {
					<-release
				}

				return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, nil
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			held.Store(true)

			results := make(chan error, 9)

			go func() { results <- e.Refresh(t.Context()) }()

			synctest.Wait()

			require.Equal(t, int64(2), calls.Load())

			for range 8 {
				go func() { results <- e.Refresh(t.Context()) }()
			}

			synctest.Wait()

			held.Store(false)
			close(release)

			for range 9 {
				assert.NoError(t, <-results)
			}

			assert.Equal(t, int64(3), calls.Load())
		})
	})

	t.Run("ShouldReturnWhenItsContextEnds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var held atomic.Bool

			release := make(chan struct{})

			config, _ := testPlainConfig(t)
			config.Metadata = func(context.Context) (federation.Metadata, error) {
				if held.Load() {
					<-release
				}

				return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, nil
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			held.Store(true)

			ctx, cancel := context.WithCancel(t.Context())

			results := make(chan error, 2)

			go func() { results <- e.Refresh(ctx) }()

			synctest.Wait()

			go func() { results <- e.Refresh(ctx) }()

			synctest.Wait()
			cancel()

			for range 2 {
				err = <-results

				assert.ErrorIs(t, err, federation.ErrServerError)
				assert.ErrorIs(t, err, context.Canceled)
			}

			close(release)
		})
	})
}

func TestSignerRotation(t *testing.T) {
	t.Run("ShouldPublishTheKeyBeforeWhatItSigns", func(t *testing.T) {
		for _, endpoint := range testSigningEndpoints() {
			t.Run(endpoint.name, func(t *testing.T) {
				r, signer := testNewFull(t)

				before := testConfigurationKeys(t, r.f, r.e)

				rotated := testRotate(t, signer)

				assert.Nil(t, before.Key(rotated))

				body := endpoint.request(t, r)

				assert.Equal(t, rotated, testVerifyAnew(t, r, body))
				assert.Empty(t, r.errs.Errors())
			})
		}
	})

	t.Run("ShouldBuildOnceWhenTheBuildDoesNotPublishTheKeyWhichSigns", func(t *testing.T) {
		r, signer := testNewFull(t)

		current := signer.signer

		published, err := current.PublicKeys(t.Context())
		require.NoError(t, err)

		next, err := federation.NewStaticSigner(testKey(t), published.Keys...)
		require.NoError(t, err)

		builds := signer.Builds()

		signer.Script([]federation.Signer{next, current}, []federation.Signer{current})
		signer.Set(next)

		for range 6 {
			require.Equal(t, http.StatusOK, testFetch(t, r.e, testLeafID).Code)
		}

		assert.Equal(t, builds+1, signer.Builds())

		reported := r.errs.Wait(t, 1)

		require.Len(t, reported, 1)
		assert.ErrorIs(t, reported[0], federation.ErrServerError)
		assert.ErrorContains(t, reported[0], "is not one of the public keys")

		require.NoError(t, r.e.Refresh(t.Context()))

		assert.NotEmpty(t, testVerifyAnew(t, r, testFetch(t, r.e, testLeafID).Body.String()))
		assert.Equal(t, builds+2, signer.Builds())
	})

	t.Run("ShouldNotBuildForEachRequestWhileTheBuildFails", func(t *testing.T) {
		r, signer := testNewFull(t)

		static, err := federation.NewStaticSigner(testKey(t))
		require.NoError(t, err)

		first, err := r.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		builds := signer.Builds()

		signer.SetSigning(static)

		for range 6 {
			testAssertError(t, testFetch(t, r.e, testLeafID), http.StatusInternalServerError, "server_error")
		}

		assert.Equal(t, builds+1, signer.Builds())

		compact, err := r.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, first, compact)
	})

	t.Run("ShouldNotBuildWhenTheSignerDoesNotReturnTheKeyWhichSigns", func(t *testing.T) {
		r, signer := testNewFull(t)

		builds := signer.Builds()

		signer.Fail(errors.New(testCause))

		for range 3 {
			testAssertError(t, testFetch(t, r.e, testLeafID), http.StatusInternalServerError, "server_error")
		}

		assert.Equal(t, builds, signer.Builds())
		assert.Len(t, r.errs.Wait(t, 3), 3)
	})

	t.Run("ShouldNotAskTheSignerForTheEntityConfiguration", func(t *testing.T) {
		r, signer := testNewFull(t)

		builds, keys, signed := signer.Builds(), signer.Keys(), signer.Signed()

		for range 10 {
			code, _, _ := testServe(t, r.e)

			require.Equal(t, http.StatusOK, code)
		}

		assert.Equal(t, keys, signer.Keys())
		assert.Equal(t, signed, signer.Signed())

		require.Equal(t, http.StatusOK, testFetch(t, r.e, testLeafID).Code)

		assert.Equal(t, builds, signer.Builds())
		assert.Equal(t, signed+1, signer.Signed())
	})
}

func TestRefreshRemovedKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}}}
		reported := &testErrors{}

		config, signer := testPlainConfig(t)
		config.Metadata, config.OnError = source.Metadata, reported.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		old, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)

		next := testKey(t)

		both, err := federation.NewStaticSigner(next, old.Keys...)
		require.NoError(t, err)

		only, err := federation.NewStaticSigner(next)
		require.NoError(t, err)

		signer.Set(both)

		require.NoError(t, e.Refresh(t.Context()))

		signer.Set(only)
		source.Fail(errors.New(testCause))

		require.Error(t, e.Refresh(t.Context()))

		_, err = e.EntityConfiguration(t.Context())

		require.ErrorIs(t, err, federation.ErrServerError)
		assert.ErrorContains(t, err, testCause)

		code, _, control := testServe(t, e)

		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Equal(t, "no-store", control)

		source.Fail(nil)

		require.NoError(t, e.Refresh(t.Context()))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, nil)
		require.NoError(t, err)

		assert.Len(t, statement.JWKS.Keys, 1)
		assert.Len(t, reported.Wait(t, 1), 1)
	})
}

func TestRefreshFromAFunctionOfTheConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			self  atomic.Pointer[entity.Entity]
			inner atomic.Pointer[error]
		)

		config, _ := testPlainConfig(t)

		metadata := config.Metadata

		config.Metadata = func(ctx context.Context) (federation.Metadata, error) {
			if e := self.Load(); e != nil {
				err := e.Refresh(ctx)

				inner.Store(&err)
			}

			return metadata(ctx)
		}

		e, err := entity.New(config)
		require.NoError(t, err)

		self.Store(e)

		start := time.Now()

		require.NoError(t, e.Refresh(t.Context()))

		assert.Less(t, time.Since(start), time.Second)

		require.NotNil(t, inner.Load())

		assert.ErrorIs(t, *inner.Load(), federation.ErrServerError)
		assert.ErrorContains(t, *inner.Load(), "a function of the Config")
	})
}

func TestRefreshTrustMarkOfTheEntityItselfWithAnotherContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var self atomic.Pointer[entity.Entity]

		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)

		reported := &testErrors{}

		config, signer := testPlainConfig(t)

		config.OnError = reported.OnError
		config.Endpoints = entity.Endpoints{TrustMarkStatus: testLeafID + "/status"}
		config.TrustMarkIssuer = &entity.TrustMarkIssuerConfig{Storage: storage, Types: map[string]entity.TrustMarkType{testMarkType: {Lifespan: time.Hour}}}
		config.TrustMarks = func(context.Context) (marks []federation.TrustMarkEntry, err error) {
			e := self.Load()
			if e == nil {
				return nil, nil
			}

			mark, err := e.IssueTrustMark(context.Background(), testMarkType, testLeafID)
			if err != nil {
				return nil, err
			}

			return []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}, nil
		}

		e, err := entity.New(config)
		require.NoError(t, err)

		self.Store(e)

		require.NoError(t, e.Refresh(t.Context()))

		old, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)

		rotated, err := federation.NewStaticSigner(testKey(t), old.Keys...)
		require.NoError(t, err)

		signer.Set(rotated)

		err = e.Refresh(t.Context())

		require.ErrorIs(t, err, federation.ErrServerError)
		assert.ErrorContains(t, err, "did not return after 10s")
		assert.ErrorContains(t, err, "a signature of the Entity waited for the build")
		assert.ErrorContains(t, err, "the context which it is given")

		synctest.Wait()

		errs := reported.Errors()

		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errs[0], "the context which it is given")
	})
}

func TestRefreshTrustMarkOfTheEntityItself(t *testing.T) {
	var self atomic.Pointer[entity.Entity]

	r, signer := testNewFull(t)

	storage := entity.NewMemoryTrustMarkStorage()

	storage.Grant(testMarkType, testResolverID)

	config := r.config

	config.TrustMarkIssuer = &entity.TrustMarkIssuerConfig{Storage: storage, Types: map[string]entity.TrustMarkType{testMarkType: {Lifespan: time.Hour}}}
	config.TrustMarks = func(ctx context.Context) (marks []federation.TrustMarkEntry, err error) {
		e := self.Load()
		if e == nil {
			return nil, nil
		}

		mark, err := e.IssueTrustMark(ctx, testMarkType, testResolverID)
		if err != nil {
			return nil, err
		}

		return []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}, nil
	}

	e, err := entity.New(config)
	require.NoError(t, err)

	self.Store(e)

	published := func() (statement *federation.EntityStatement) {
		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		statement, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, r.f.Options())
		require.NoError(t, err)

		return statement
	}

	require.Empty(t, published().TrustMarks)

	kid := testRotate(t, signer)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	require.NoError(t, e.Refresh(ctx))

	statement := published()

	require.Len(t, statement.TrustMarks, 1)

	mark, err := federation.VerifyTrustMark(statement.TrustMarks[0].TrustMark, statement.JWKS, r.f.Options())
	require.NoError(t, err)

	assert.Equal(t, testResolverID, mark.Subject)
	assert.Len(t, statement.JWKS.Key(kid), 1)
	assert.Empty(t, r.errs.Errors())
}

func TestSignerRotationInParallel(t *testing.T) {
	r, signer := testNewFull(t)

	endpoints := testSigningEndpoints()

	var (
		wg      sync.WaitGroup
		rotated atomic.Value
		after   atomic.Int64
	)

	rotated.Store("")

	stop := make(chan struct{})

	for _, endpoint := range endpoints {
		for range 4 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}

					expected := rotated.Load().(string)

					body := endpoint.request(t, r)

					if kid := testVerifyAnew(t, r, body); expected != "" && assert.Equal(t, expected, kid) {
						after.Add(1)
					}

					if recorder := testRequest(t, r.e.ServeList, http.MethodGet, "/list"); !assert.Equal(t, http.StatusOK, recorder.Code) {
						return
					}
				}
			})
		}
	}

	time.Sleep(20 * time.Millisecond)

	first := testRotate(t, signer)

	rotated.Store(first)

	deadline := time.Now().Add(10 * time.Second)

	for after.Load() < int64(8*len(endpoints)) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	close(stop)
	wg.Wait()

	assert.GreaterOrEqual(t, after.Load(), int64(8*len(endpoints)))
	assert.Empty(t, r.errs.Errors())
	assert.NotNil(t, testConfigurationKeys(t, r.f, r.e).Key(first))
}

type testRotatingSigner struct {
	mu          sync.Mutex
	signer      federation.Signer
	signing     federation.Signer
	signings    []federation.Signer
	publication []federation.Signer
	signErr     error
	builds      int
	keys        int
	signed      int
}

func (s *testRotatingSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.mu.Lock()

	s.signed++

	signer, err := s.signer, s.signErr

	switch {
	case len(s.signings) != 0:
		signer, s.signings = s.signings[0], s.signings[1:]
	case s.signing != nil:
		signer = s.signing
	}

	s.mu.Unlock()

	if err != nil {
		return nil, err
	}

	return signer.SigningKey(ctx)
}

func (s *testRotatingSigner) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	s.mu.Lock()

	s.keys++

	signer := s.signer

	if len(s.publication) != 0 {
		signer, s.publication = s.publication[0], s.publication[1:]
	}

	s.mu.Unlock()

	return signer.PublicKeys(ctx)
}

func (s *testRotatingSigner) Metadata(context.Context) (metadata federation.Metadata, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.builds++

	return nil, nil
}

func (s *testRotatingSigner) Set(signer federation.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.signer = signer
}

func (s *testRotatingSigner) SetSigning(signer federation.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.signing = signer
}

func (s *testRotatingSigner) Script(signings, publication []federation.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.signings, s.publication = signings, publication
}

func (s *testRotatingSigner) Fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.signErr = err
}

func (s *testRotatingSigner) Builds() (builds int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.builds
}

func (s *testRotatingSigner) Keys() (keys int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.keys
}

func (s *testRotatingSigner) Signed() (signed int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.signed
}

type testSigningEndpoint struct {
	name    string
	request func(t *testing.T, r *testResolver) (body string)
}

func testSigningEndpoints() (endpoints []testSigningEndpoint) {
	get := func(handler func(r *testResolver) http.HandlerFunc, target string) func(t *testing.T, r *testResolver) string {
		return func(t *testing.T, r *testResolver) string {
			recorder := testRequest(t, handler(r), http.MethodGet, target)

			if !assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String()) {
				return ""
			}

			return recorder.Body.String()
		}
	}

	mark := get(func(r *testResolver) http.HandlerFunc { return r.e.ServeTrustMark }, "/mark?trust_mark_type="+url.QueryEscape(testMarkType)+"&sub="+url.QueryEscape(testLeafID))

	return []testSigningEndpoint{
		{"Fetch", get(func(r *testResolver) http.HandlerFunc { return r.e.ServeFetch }, "/fetch?sub="+url.QueryEscape(testLeafID))},
		{"HistoricalKeys", get(func(r *testResolver) http.HandlerFunc { return r.e.ServeHistoricalKeys }, testHistoricalPath)},
		{"SignedJWKS", get(func(r *testResolver) http.HandlerFunc {
			return r.e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty)
		}, testSignedPath)},
		{"TrustMark", mark},
		{"TrustMarkStatus", func(t *testing.T, r *testResolver) string {
			issued := mark(t, r)
			if issued == "" {
				return ""
			}

			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/status", strings.NewReader(url.Values{"trust_mark": {issued}}.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			recorder := httptest.NewRecorder()

			r.e.ServeTrustMarkStatus(recorder, request)

			if !assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String()) {
				return ""
			}

			return recorder.Body.String()
		}},
		{"Resolve", get(func(r *testResolver) http.HandlerFunc { return r.e.ServeResolve }, testResolveTarget(testLeafID, testAnchorID))},
	}
}

func testNewFull(t *testing.T) (r *testResolver, signer *testRotatingSigner) {
	t.Helper()

	r = testNewResolver(t, func(r *testResolver) {
		signer = &testRotatingSigner{signer: r.config.Signer}

		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)

		protocol := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}}

		keys, err := r.leaf.Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		raw, err := json.Marshal(keys)
		require.NoError(t, err)

		r.config.Signer, r.config.Metadata = signer, signer.Metadata
		r.config.Subordinates = entity.NewMemorySubordinateStorage(&entity.Subordinate{EntityID: testLeafID, JWKS: raw})
		r.config.HistoricalKeys = &testHistory{}
		r.config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){
			federation.EntityTypeOpenIDRelyingParty: func(context.Context) (*jose.JSONWebKeySet, error) { return protocol, nil },
		}
		r.config.TrustMarkIssuer = &entity.TrustMarkIssuerConfig{Storage: storage, Types: map[string]entity.TrustMarkType{testMarkType: {Lifespan: time.Hour}}}
		r.config.Endpoints = entity.Endpoints{
			Fetch:           testResolverID + "/fetch",
			List:            testResolverID + "/list",
			Resolve:         testResolverID + "/resolve",
			TrustMark:       testResolverID + "/mark",
			TrustMarkStatus: testResolverID + "/status",
			TrustMarkList:   testResolverID + "/marked",
			HistoricalKeys:  testResolverID + testHistoricalPath,
		}
	})

	return r, signer
}

func testRotate(t *testing.T, signer *testRotatingSigner) (kid string) {
	t.Helper()

	published, err := signer.signer.PublicKeys(t.Context())
	require.NoError(t, err)

	rotated, err := federation.NewStaticSigner(testKey(t), published.Keys...)
	require.NoError(t, err)

	key, err := rotated.SigningKey(t.Context())
	require.NoError(t, err)

	signer.Set(rotated)

	return key.KeyID
}

func testVerifyAnew(t *testing.T, r *testResolver, compact string) (kid string) {
	t.Helper()

	if compact == "" {
		return ""
	}

	code, body, _ := testServe(t, r.e)

	if !assert.Equal(t, http.StatusOK, code) {
		return ""
	}

	statement, err := federation.ParseEntityStatement(body, federation.KindEntityStatement, r.f.Options())

	if !assert.NoError(t, err) || !assert.NoError(t, statement.VerifySignature(statement.JWKS)) {
		return ""
	}

	signed, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.EdDSA, jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.PS256})

	if !assert.NoError(t, err) || !assert.Len(t, signed.Signatures, 1) {
		return ""
	}

	kid = signed.Signatures[0].Protected.KeyID

	keys := statement.JWKS.Key(kid)

	if !assert.Len(t, keys, 1, "the Entity Configuration which is served has no key %q", kid) {
		return ""
	}

	_, err = signed.Verify(keys[0])

	assert.NoError(t, err)

	return kid
}
