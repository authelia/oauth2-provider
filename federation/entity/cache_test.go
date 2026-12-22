// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestEntityConfigurationCache(t *testing.T) {
	t.Run("ShouldServeTheSameConfigurationForATenthOfTheLifespan", func(t *testing.T) {
		f := federationtest.New(t)

		source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}

		config := testLeafConfig(f)
		config.Lifespan, config.Metadata = time.Hour, source.Metadata

		start := f.Now()

		e, err := entity.New(config)
		require.NoError(t, err)
		assert.Equal(t, 1, source.Calls())

		first, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		f.SetNow(start.Add(6*time.Minute - time.Second))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, first, compact)
		assert.Equal(t, 1, source.Calls())

		f.SetNow(start.Add(6 * time.Minute))

		second, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.NotEqual(t, first, second)
		assert.Equal(t, 2, source.Calls())
		assert.Equal(t, float64(start.Add(6*time.Minute).Unix()), testSegment(t, second, 1)["iat"])

		f.SetNow(start.Add(12*time.Minute - time.Second))

		compact, err = e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, second, compact)
		assert.Equal(t, 2, source.Calls())
	})

	t.Run("ShouldNotServeAConfigurationPastItsExpiry", func(t *testing.T) {
		source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}

		start := time.Unix(1700000000, 0)

		var now atomic.Int64

		now.Store(start.Add(950 * time.Millisecond).UnixNano())

		opts := &federation.Options{Clock: testClockFunc(func() time.Time { return time.Unix(0, now.Load()) })}

		config, _ := testPlainConfig(t)
		config.Lifespan, config.Metadata, config.Options = time.Second, source.Metadata, opts

		e, err := entity.New(config)
		require.NoError(t, err)

		now.Store(start.Add(1025 * time.Millisecond).UnixNano())

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, opts)
		require.NoError(t, err)

		assert.Equal(t, 2, source.Calls())
		assert.Equal(t, start.Add(2*time.Second).Unix(), statement.ExpiresAt)
	})

	t.Run("ShouldNotServeAConfigurationPastTheExpiryOfATrustMark", func(t *testing.T) {
		f := federationtest.New(t)

		tmi := testEntitySigner(f, testIssuerID)

		short, long := testMark(t, f, tmi, testLeafID, testMarkType, time.Minute), testMark(t, f, tmi, testLeafID, testOtherMarkType, 0)

		source := &testSource{
			metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}},
			marks:    []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: short}, {Type: testOtherMarkType, TrustMark: long}},
		}

		config := testLeafConfig(f)
		config.Lifespan, config.Metadata, config.TrustMarks = time.Hour, source.Metadata, source.Marks

		start := f.Now()

		e, err := entity.New(config)
		require.NoError(t, err)

		f.SetNow(start.Add(time.Minute - time.Second))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Len(t, testSegment(t, compact, 1)["trust_marks"], 2)
		assert.Equal(t, 1, source.Calls())

		f.SetNow(start.Add(time.Minute))

		compact, err = e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []any{map[string]any{"trust_mark_type": testOtherMarkType, "trust_mark": long}}, testSegment(t, compact, 1)["trust_marks"])
		assert.Equal(t, 2, source.Calls())

		f.SetNow(start.Add(7*time.Minute - time.Second))

		_, err = e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, 2, source.Calls())
	})

	t.Run("ShouldServeTheKeysOfTheSignerWithinATenthOfTheLifespanOfARotation", func(t *testing.T) {
		f := federationtest.New(t)

		old, err := federation.NewStaticSigner(testKey(t))
		require.NoError(t, err)

		rotated, err := federation.NewStaticSigner(testKey(t))
		require.NoError(t, err)

		signer := &testSigner{signer: old}

		config := testLeafConfig(f)
		config.Lifespan, config.Signer = time.Hour, signer

		start := f.Now()

		e, err := entity.New(config)
		require.NoError(t, err)

		signer.Set(rotated)

		current, err := rotated.PublicKeys(t.Context())
		require.NoError(t, err)

		f.SetNow(start.Add(6*time.Minute - time.Second))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		assert.NoError(t, statement.VerifySignature(statement.JWKS))
		assert.Error(t, statement.VerifySignature(current))

		f.SetNow(start.Add(6 * time.Minute))

		compact, err = e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		statement, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		assert.NoError(t, statement.VerifySignature(current))
		require.Len(t, statement.JWKS.Keys, 1)
		assert.Equal(t, current.Keys[0].KeyID, statement.JWKS.Keys[0].KeyID)
	})

	t.Run("ShouldBuildWhenTheClockIsBeforeTheConfiguration", func(t *testing.T) {
		f := federationtest.New(t)

		source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}

		config := testLeafConfig(f)
		config.Lifespan, config.Metadata = time.Hour, source.Metadata

		start := f.Now()

		e, err := entity.New(config)
		require.NoError(t, err)

		f.SetNow(start.Add(-time.Hour))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, float64(start.Add(-time.Hour).Unix()), testSegment(t, compact, 1)["iat"])
		assert.Equal(t, 2, source.Calls())

		_, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
		assert.NoError(t, err)
	})

	t.Run("ShouldNotServeABuildIssuedAfterTheClockWhichWentBack", func(t *testing.T) {
		f := federationtest.New(t)

		var calls atomic.Int32

		entered, release := make(chan struct{}), make(chan struct{})

		config := testLeafConfig(f)
		config.Lifespan = time.Hour
		config.Metadata = func(context.Context) (federation.Metadata, error) {
			if calls.Add(1) == 2 {
				close(entered)
				<-release
			}

			return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, nil
		}

		start := f.Now()

		e, err := entity.New(config)
		require.NoError(t, err)

		f.SetNow(start.Add(7 * time.Minute))

		done := make(chan error, 1)

		go func() {
			_, err := e.EntityConfiguration(t.Context())
			done <- err
		}()

		<-entered

		f.SetNow(start.Add(time.Minute))

		close(release)

		err = <-done

		assert.ErrorIs(t, err, federation.ErrServerError)
		assert.ErrorContains(t, err, "not one which is served at the current time")

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, float64(start.Add(time.Minute).Unix()), testSegment(t, compact, 1)["iat"])
		assert.Equal(t, int32(3), calls.Load())
	})

	t.Run("ShouldTakeTheTimeOnceForABuild", func(t *testing.T) {
		f := federationtest.New(t)

		var calls atomic.Int64

		start := f.Now()

		config := testLeafConfig(f)
		config.Lifespan = time.Hour
		config.Options = &federation.Options{Clock: testClockFunc(func() time.Time { return start.Add(time.Duration(calls.Add(1)) * 7 * time.Minute) })}

		e, err := entity.New(config)
		require.NoError(t, err)
		assert.Equal(t, int64(2), calls.Load())

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)
		assert.Equal(t, int64(4), calls.Load())

		claims := testSegment(t, compact, 1)

		assert.Equal(t, float64(start.Add(21*time.Minute).Unix()), claims["iat"])
		assert.Equal(t, float64(start.Add(21*time.Minute+time.Hour).Unix()), claims["exp"])
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		f := federationtest.New(t)

		tmi := testEntitySigner(f, testIssuerID)

		source := &testSource{
			metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}},
			marks:    []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: testMark(t, f, tmi, testAnchorID, testMarkType, time.Hour)}},
		}

		config := testAnchorConfig(f)
		config.Lifespan, config.Metadata, config.TrustMarks = 10*time.Minute, source.Metadata, source.Marks
		config.TrustMarkIssuers = map[string][]string{testMarkType: {testIssuerID}}

		e, err := entity.New(config)
		require.NoError(t, err)

		opts := f.Options()
		opts.ClockSkew = time.Hour

		var (
			wg       sync.WaitGroup
			failures sync.Map
		)

		for range 16 {
			wg.Go(func() {
				for i := range 200 {
					if i%2 == 0 {
						compact, err := e.EntityConfiguration(t.Context())
						if err != nil {
							failures.Store(err.Error(), true)
						} else if err = testCurrent(compact, opts); err != nil {
							failures.Store(err.Error(), true)
						}

						continue
					}

					recorder := httptest.NewRecorder()

					e.ServeEntityConfiguration(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, federation.WellKnownPath, nil))

					if recorder.Code != http.StatusOK {
						failures.Store(recorder.Body.String(), true)
					} else if err := testCurrent(recorder.Body.String(), opts); err != nil {
						failures.Store(err.Error(), true)
					}
				}
			})
		}

		wg.Go(func() {
			for range 100 {
				f.SetNow(f.Now().Add(time.Second))
			}
		})

		wg.Wait()

		failures.Range(func(failure, _ any) bool {
			assert.Fail(t, failure.(string))

			return true
		})

		assert.GreaterOrEqual(t, source.Calls(), 2)
	})
}

func TestEntityConfigurationFailure(t *testing.T) {
	t.Run("ShouldServeThePreviousConfigurationAfterAFailedBuild", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.Metadata, config.OnError = source.Metadata, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			time.Sleep(6 * time.Minute)

			source.Fail(errors.New(testCause))

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)
			assert.Equal(t, 2, source.Calls())

			errs := reported.Wait(t, 1)

			require.Len(t, errs, 1)
			assert.ErrorIs(t, errs[0], federation.ErrServerError)
			assert.ErrorContains(t, errs[0], testCause)

			code, body, control := testServe(t, e)

			assert.Equal(t, http.StatusOK, code)
			assert.Equal(t, first, body)
			assert.Equal(t, "max-age=0", control)
			assert.Equal(t, 2, source.Calls())

			time.Sleep(testRetryDelay)

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)

			synctest.Wait()

			assert.Equal(t, 3, source.Calls())
			assert.Len(t, reported.Wait(t, 2), 2)

			time.Sleep(6*time.Minute - testRetryDelay - time.Second)

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)

			synctest.Wait()
			time.Sleep(time.Second)

			compact, err = e.EntityConfiguration(t.Context())
			assert.Empty(t, compact)
			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, testCause)

			code, body, control = testServe(t, e)

			assert.Equal(t, http.StatusInternalServerError, code)
			assert.NotContains(t, body, testCause)
			assert.Equal(t, "no-store", control)
			assert.Equal(t, 4, source.Calls())
			assert.Len(t, reported.Wait(t, 3), 3)

			source.Fail(nil)

			time.Sleep(testRetryDelay)

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.NotEqual(t, first, compact)

			code, body, control = testServe(t, e)

			assert.Equal(t, http.StatusOK, code)
			assert.Equal(t, compact, body)
			assert.Equal(t, "max-age=360", control)
			assert.Equal(t, 5, source.Calls())
			assert.Len(t, reported.Wait(t, 3), 3)
		})
	})

	t.Run("ShouldNotServeThePreviousConfigurationWithAKeyWhichIsGone", func(t *testing.T) {
		testCases := []struct {
			name   string
			change func(t *testing.T, source *testSource, signer *testSigner)
			served bool
		}{
			{"ShouldNotServeWhenTheKeyIsReplaced", func(t *testing.T, source *testSource, signer *testSigner) {
				rotated, err := federation.NewStaticSigner(testKey(t))
				require.NoError(t, err)

				signer.Set(rotated)
				source.Fail(errors.New(testCause))
			}, false},
			{"ShouldServeWhenAKeyIsAdded", func(t *testing.T, source *testSource, signer *testSigner) {
				keys, err := signer.PublicKeys(t.Context())
				require.NoError(t, err)

				rotated, err := federation.NewStaticSigner(testKey(t), keys.Keys...)
				require.NoError(t, err)

				signer.Set(rotated)
				source.Fail(errors.New(testCause))
			}, true},
			{"ShouldServeWhenTheKeysAreTheSame", func(_ *testing.T, source *testSource, _ *testSigner) { source.Fail(errors.New(testCause)) }, true},
			{"ShouldServeWhenPublicKeysFails", func(_ *testing.T, _ *testSource, signer *testSigner) { signer.FailKeys(errors.New(testCause)) }, true},
			{"ShouldNotServeWhenTheSignerHasNoKey", func(_ *testing.T, _ *testSource, signer *testSigner) { signer.Set(nil) }, false},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}

					config, signer := testPlainConfig(t)
					config.Metadata = source.Metadata

					e, err := entity.New(config)
					require.NoError(t, err)

					first, err := e.EntityConfiguration(t.Context())
					require.NoError(t, err)

					time.Sleep(6 * time.Minute)

					tc.change(t, source, signer)

					compact, err := e.EntityConfiguration(t.Context())

					code, body, control := testServe(t, e)

					if tc.served {
						require.NoError(t, err)
						assert.Equal(t, first, compact)
						assert.Equal(t, http.StatusOK, code)
						assert.Equal(t, first, body)
						assert.Equal(t, "max-age=0", control)

						return
					}

					assert.Empty(t, compact)
					assert.ErrorIs(t, err, federation.ErrServerError)
					assert.Equal(t, http.StatusInternalServerError, code)
					assert.Equal(t, "no-store", control)
				})
			})
		}
	})
}

func TestEntityConfigurationFailedBuild(t *testing.T) {
	t.Run("ShouldNotServeThePreviousConfigurationWithAKeyWhichIsGoneHoweverTheBuildFails", func(t *testing.T) {
		ways := map[string]int{"Fails": testFails, "Panics": testPanics, "IgnoresItsContext": testIgnores, "WaitsForItsContext": testWaits}

		for _, function := range []string{"Metadata", "AuthorityHints", "TrustMarks"} {
			for name, way := range ways {
				for _, rotated := range []bool{true, false} {
					t.Run(function+name+"/Rotated="+strconv.FormatBool(rotated), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							var broken atomic.Bool

							release := make(chan struct{})

							config, signer := testPlainConfig(t)

							testBreak(&config, function, way, &broken, release)

							e, err := entity.New(config)
							require.NoError(t, err)

							first, err := e.EntityConfiguration(t.Context())
							require.NoError(t, err)

							time.Sleep(6 * time.Minute)

							if rotated {
								replaced, err := federation.NewStaticSigner(testKey(t))
								require.NoError(t, err)

								signer.Set(replaced)
							}

							broken.Store(true)

							compact, err := e.EntityConfiguration(t.Context())

							code, body, _ := testServe(t, e)

							close(release)

							if rotated {
								assert.Empty(t, compact)
								assert.ErrorIs(t, err, federation.ErrServerError)
								assert.Equal(t, http.StatusInternalServerError, code)

								return
							}

							require.NoError(t, err)
							assert.Equal(t, first, compact)
							assert.Equal(t, http.StatusOK, code)
							assert.Equal(t, first, body)
						})
					})
				}
			}
		}
	})

	t.Run("ShouldNotServeThePreviousConfigurationWithAKeyWhichIsGoneAfterALaterFailure", func(t *testing.T) {
		for name, later := range map[string]func(signer *testSigner){
			"WhichStartsNoBuild":        func(*testSigner) {},
			"WhichDoesNotObtainTheKeys": func(signer *testSigner) { signer.FailKeys(errors.New(testCause)) },
		} {
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var broken atomic.Bool

					release := make(chan struct{})

					config, signer := testPlainConfig(t)

					way := testIgnores

					if name != "WhichStartsNoBuild" {
						way = testPanics
					}

					testBreak(&config, "Metadata", way, &broken, release)

					e, err := entity.New(config)
					require.NoError(t, err)

					time.Sleep(6 * time.Minute)

					replaced, err := federation.NewStaticSigner(testKey(t))
					require.NoError(t, err)

					signer.Set(replaced)
					broken.Store(true)

					code, _, _ := testServe(t, e)
					assert.Equal(t, http.StatusInternalServerError, code)

					later(signer)

					for range 3 {
						time.Sleep(testRetryDelay)

						code, _, _ = testServe(t, e)
						assert.Equal(t, http.StatusInternalServerError, code)
					}

					close(release)
				})
			})
		}
	})

	t.Run("ShouldMeasureThePauseAfterAFailureWithoutTheClockOfTheOptions", func(t *testing.T) {
		for name, back := range map[string]time.Duration{"Frozen": 0, "SetBack": 30 * time.Minute} {
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var offset atomic.Int64

					start := time.Now()

					source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}

					config, _ := testPlainConfig(t)
					config.Metadata = source.Metadata
					config.Options = &federation.Options{Clock: testClockFunc(func() time.Time { return start.Add(time.Duration(offset.Load())) })}

					e, err := entity.New(config)
					require.NoError(t, err)

					offset.Store(int64(time.Hour))

					source.Fail(errors.New(testCause))

					_, err = e.EntityConfiguration(t.Context())
					require.ErrorContains(t, err, testCause)

					source.Fail(nil)

					offset.Store(int64(time.Hour - back))

					_, err = e.EntityConfiguration(t.Context())
					require.ErrorContains(t, err, testCause)

					time.Sleep(testRetryDelay)

					compact, err := e.EntityConfiguration(t.Context())
					require.NoError(t, err)

					assert.Equal(t, float64(start.Add(time.Hour-back).Unix()), testSegment(t, compact, 1)["iat"])
					assert.Equal(t, 3, source.Calls())
				})
			})
		}
	})
}

func TestEntityConfigurationPrevious(t *testing.T) {
	t.Run("ShouldNotServeThePreviousConfigurationPastTheExpiryOfATrustMark", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			issuer, err := federation.NewStaticSigner(testKey(t))
			require.NoError(t, err)

			source := &testSource{
				metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}},
				marks:    []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: testMarkAt(t, time.Now(), issuer, testLeafID, testMarkType, 7*time.Minute)}},
			}

			config, _ := testPlainConfig(t)
			config.Metadata, config.TrustMarks = source.Metadata, source.Marks

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			time.Sleep(6 * time.Minute)

			source.Fail(errors.New(testCause))

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)

			time.Sleep(time.Minute)

			compact, err = e.EntityConfiguration(t.Context())
			assert.Empty(t, compact)
			assert.ErrorIs(t, err, federation.ErrServerError)
		})
	})

	t.Run("ShouldNotServeABuildWhichEndsPastTheExpiryOfATrustMark", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			issuer, err := federation.NewStaticSigner(testKey(t))
			require.NoError(t, err)

			source := &testSource{
				metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}},
				marks:    []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: testMarkAt(t, time.Now(), issuer, testLeafID, testMarkType, 7*time.Minute)}},
			}

			var delay atomic.Int64

			config, _ := testPlainConfig(t)
			config.TrustMarks = source.Marks
			config.Metadata = func(ctx context.Context) (federation.Metadata, error) {
				time.Sleep(time.Duration(delay.Load()))

				return source.Metadata(ctx)
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			time.Sleep(7*time.Minute - 5*time.Second)

			delay.Store(int64(6 * time.Second))

			compact, err := e.EntityConfiguration(t.Context())
			assert.Empty(t, compact)
			assert.ErrorIs(t, err, federation.ErrServerError)

			delay.Store(0)

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.NotContains(t, testSegment(t, compact, 1), "trust_marks")
		})
	})

	t.Run("ShouldNotServeThePreviousConfigurationWhenABuildFailsPastTheExpiryOfATrustMark", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			issuer, err := federation.NewStaticSigner(testKey(t))
			require.NoError(t, err)

			source := &testSource{
				metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}},
				marks:    []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: testMarkAt(t, time.Now(), issuer, testLeafID, testMarkType, 7*time.Minute)}},
			}

			var delay atomic.Int64

			config, _ := testPlainConfig(t)
			config.TrustMarks = source.Marks
			config.Metadata = func(ctx context.Context) (federation.Metadata, error) {
				time.Sleep(time.Duration(delay.Load()))

				return source.Metadata(ctx)
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			time.Sleep(7*time.Minute - 5*time.Second)

			delay.Store(int64(6 * time.Second))
			source.Fail(errors.New(testCause))

			compact, err := e.EntityConfiguration(t.Context())

			assert.Empty(t, compact)
			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, testCause)
		})
	})

	t.Run("ShouldWaitBeforeTheNextBuildAfterAFailure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.Metadata, config.OnError = source.Metadata, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			time.Sleep(time.Hour)

			source.Fail(errors.New(testCause))

			for range 3 {
				_, err = e.EntityConfiguration(t.Context())
				assert.ErrorContains(t, err, testCause)

				time.Sleep(testRetryDelay - time.Second)
			}

			assert.Equal(t, 3, source.Calls())
			assert.Len(t, reported.Wait(t, 2), 2)

			source.Fail(nil)

			_, err = e.EntityConfiguration(t.Context())
			assert.ErrorContains(t, err, testCause)

			time.Sleep(time.Second)

			_, err = e.EntityConfiguration(t.Context())
			assert.NoError(t, err)
			assert.Equal(t, 4, source.Calls())
		})
	})
}

func TestEntityConfigurationBuild(t *testing.T) {
	t.Run("ShouldBuildOnceForTheCallersWhichWait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32

			release := make(chan struct{})
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.OnError = reported.OnError
			config.Metadata = func(ctx context.Context) (federation.Metadata, error) {
				if calls.Add(1) == 2 {
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}

				return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, nil
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			time.Sleep(6 * time.Minute)

			results := make(chan string, 8)

			for range 8 {
				go func() {
					compact, err := e.EntityConfiguration(t.Context())
					if err != nil {
						compact = err.Error()
					}

					results <- compact
				}()
			}

			ctx, cancel := context.WithCancel(t.Context())

			cancelled := make(chan error, 1)

			go func() {
				_, err := e.EntityConfiguration(ctx)

				cancelled <- err
			}()

			synctest.Wait()

			assert.Equal(t, int32(2), calls.Load())
			assert.Empty(t, results)

			cancel()
			synctest.Wait()

			err = <-cancelled

			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorIs(t, err, context.Canceled)
			assert.Empty(t, results)

			close(release)
			synctest.Wait()

			require.Len(t, results, 8)

			built := <-results

			assert.NotEqual(t, first, built)

			_, err = federation.ParseEntityStatement(built, federation.KindEntityStatement, nil)
			assert.NoError(t, err)

			for range 7 {
				assert.Equal(t, built, <-results)
			}

			assert.Equal(t, int32(2), calls.Load())
			assert.Empty(t, reported.Errors())
		})
	})

	t.Run("ShouldReportAFailedBuildOnce", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.Metadata, config.OnError = source.Metadata, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			time.Sleep(time.Hour)

			source.Fail(errors.New(testCause))

			var wg sync.WaitGroup

			for range 8 {
				wg.Go(func() {
					_, err := e.EntityConfiguration(t.Context())

					assert.ErrorContains(t, err, testCause)

					code, _, _ := testServe(t, e)

					assert.Equal(t, http.StatusInternalServerError, code)
				})
			}

			wg.Wait()

			assert.Equal(t, 2, source.Calls())
			assert.Len(t, reported.Wait(t, 1), 1)
		})
	})

	t.Run("ShouldNotUseABuildWhichEndsLate", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32

			release := make(chan struct{})
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.OnError = reported.OnError
			config.Metadata = func(context.Context) (federation.Metadata, error) {
				n := calls.Add(1)

				if n == 2 {
					<-release
				}

				return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": strconv.Itoa(int(n))}}, nil
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			time.Sleep(6 * time.Minute)

			start := time.Now()

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)
			assert.Equal(t, testBuildTimeout, time.Since(start))

			errs := reported.Wait(t, 1)

			require.Len(t, errs, 1)
			assert.ErrorIs(t, errs[0], context.DeadlineExceeded)

			close(release)
			synctest.Wait()

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)

			time.Sleep(testRetryDelay)

			compact, err = e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, first, compact)

			synctest.Wait()

			second, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, "3", testSegment(t, second, 1)["metadata"].(map[string]any)[federation.EntityTypeOpenIDRelyingParty].(map[string]any)["client_name"])
			assert.Equal(t, int32(3), calls.Load())
			assert.Len(t, reported.Wait(t, 1), 1)
		})
	})

	t.Run("ShouldNotStartABuildWhileBuildsDoNotReturn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32

			release := make(chan struct{})

			config, _ := testPlainConfig(t)
			config.Metadata = func(context.Context) (federation.Metadata, error) {
				if calls.Add(1) > 1 {
					<-release
				}

				return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, nil
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			time.Sleep(time.Hour)

			start := time.Now()

			_, err = e.EntityConfiguration(t.Context())
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, testBuildTimeout, time.Since(start))

			time.Sleep(testRetryDelay)

			for range 3 {
				start = time.Now()

				_, err = e.EntityConfiguration(t.Context())
				assert.ErrorIs(t, err, federation.ErrServerError)
				assert.ErrorContains(t, err, "has not returned")
				assert.Zero(t, time.Since(start))

				time.Sleep(testRetryDelay)
			}

			assert.Equal(t, int32(2), calls.Load())

			close(release)
			synctest.Wait()

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			_, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, nil)
			assert.NoError(t, err)
			assert.Equal(t, int32(3), calls.Load())
		})
	})

	t.Run("ShouldRecoverAPanicOfABuild", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.Metadata, config.OnError = source.Metadata, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			time.Sleep(time.Hour)

			source.mu.Lock()
			source.panics = true
			source.mu.Unlock()

			_, err = e.EntityConfiguration(t.Context())
			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "panicked")

			errs := reported.Wait(t, 1)

			require.Len(t, errs, 1)
			assert.ErrorContains(t, errs[0], testCause)

			source.mu.Lock()
			source.panics = false
			source.mu.Unlock()

			time.Sleep(testRetryDelay)

			_, err = e.EntityConfiguration(t.Context())
			assert.NoError(t, err)
		})
	})

	t.Run("ShouldLeaveOutAndReportTheTrustMarkWhichIsRefused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			issuer, err := federation.NewStaticSigner(testKey(t))
			require.NoError(t, err)

			held := testMarkAt(t, time.Now(), issuer, testLeafID, testMarkType, 0)

			source := &testSource{
				metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}},
				marks:    []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: held}},
			}
			reported := &testErrors{}

			config, _ := testPlainConfig(t)
			config.Metadata, config.TrustMarks, config.OnError = source.Metadata, source.Marks, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			source.mu.Lock()
			source.marks = []federation.TrustMarkEntry{
				{Type: testOtherMarkType, TrustMark: held},
				{Type: testMarkType, TrustMark: held},
				{Type: testMarkType, TrustMark: testMarkAt(t, time.Now(), issuer, testOtherID, testMarkType, 0)},
				{Type: testMarkType, TrustMark: "a.b.c"},
			}
			source.mu.Unlock()

			for i := range 2 {
				time.Sleep(6 * time.Minute)

				compact, err := e.EntityConfiguration(t.Context())
				require.NoError(t, err)

				assert.Equal(t, []any{map[string]any{"trust_mark_type": testMarkType, "trust_mark": held}}, testSegment(t, compact, 1)["trust_marks"])
				assert.Equal(t, "max-age=360", testControl(t, e))

				errs := reported.Wait(t, 3*(i+1))

				require.Len(t, errs, 3*(i+1))
				assert.ErrorContains(t, errs[3*i], "index 0")
				assert.ErrorContains(t, errs[3*i+1], "index 2")
				assert.ErrorContains(t, errs[3*i+2], "index 3")
			}
		})
	})

	t.Run("ShouldCopyTheOptions", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			opts := &federation.Options{
				Algorithms:     []jose.SignatureAlgorithm{jose.EdDSA},
				CriticalClaims: []string{"claim"},
				TrustMarkTypes: map[string][]string{testMarkType: {"member+jwt"}},
			}

			config, _ := testPlainConfig(t)
			config.Options = opts

			e, err := entity.New(config)
			require.NoError(t, err)

			opts.Algorithms[0] = "HS256"
			opts.TrustMarkTypes[testMarkType][0] = federation.TypeEntityStatement
			opts.TrustMarkTypes[testOtherMarkType] = []string{federation.TypeEntityStatement}
			opts.Clock = testClockFunc(func() time.Time { return time.Time{} })

			time.Sleep(6 * time.Minute)

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			assert.Equal(t, float64(time.Now().Unix()), testSegment(t, compact, 1)["iat"])
		})
	})
}

const (
	testFails = iota + 1
	testPanics
	testIgnores
	testWaits
)

func testBreak(config *entity.Config, function string, way int, broken *atomic.Bool, release chan struct{}) {
	act := func(ctx context.Context) (err error) {
		if !broken.Load() {
			return nil
		}

		switch way {
		case testPanics:
			panic(testCause)
		case testIgnores:
			<-release
		case testWaits:
			<-ctx.Done()
		}

		return errors.New(testCause)
	}

	switch function {
	case "Metadata":
		config.Metadata = func(ctx context.Context) (federation.Metadata, error) {
			return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, act(ctx)
		}
	case "AuthorityHints":
		config.AuthorityHints = func(ctx context.Context) ([]string, error) { return []string{testIntermediateID}, act(ctx) }
	case "TrustMarks":
		config.TrustMarks = func(ctx context.Context) ([]federation.TrustMarkEntry, error) { return nil, act(ctx) }
	}
}

func testServe(t *testing.T, e *entity.Entity) (code int, body, control string) {
	t.Helper()

	recorder := httptest.NewRecorder()

	e.ServeEntityConfiguration(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, federation.WellKnownPath, nil))

	return recorder.Code, recorder.Body.String(), recorder.Header().Get("Cache-Control")
}

func testControl(t *testing.T, e *entity.Entity) (control string) {
	t.Helper()

	_, _, control = testServe(t, e)

	return control
}
