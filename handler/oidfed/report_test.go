// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
)

func TestOnError(t *testing.T) {
	setup := func(t *testing.T, mutate ...func(e *testEnv)) (e *testEnv, lost *testErrors) {
		t.Helper()

		lost = &testErrors{}

		return newTestEnv(t, append([]func(e *testEnv){func(e *testEnv) { e.config.OnError = lost.add }}, mutate...)...), lost
	}

	t.Run("ShouldReportALaterTrustChainWhichWasRefused", func(t *testing.T) {
		e, lost := setup(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		e.refuse = errors.New("the reason of the operator")

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		lost.require(t, "the reason of the operator")

		// The error of a resolution which the request is answered with is not lost.
		e.f.SetNow(e.f.Now().Add(time.Hour))

		for _, chain := range [][]string{nil, e.rp.Chain(testA)} {
			_, err = e.resolveWith(t, chain)
			requireRefused(t, err, oauth2.ErrInvalidTrustChain)
			lost.require(t)
		}
	})

	t.Run("ShouldReportALimitWhichKeptALaterTrustChainFromUse", func(t *testing.T) {
		e, lost := setup(t, func(e *testEnv) { e.config.ResolutionRatePerDomain, e.config.ResolutionBurstPerDomain = 0.0001, 1 })

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		lost.require(t, "the limit of resolutions per second of its domain is reached")
	})

	t.Run("ShouldReportATrustChainWhichWasIgnored", func(t *testing.T) {
		e, lost := setup(t)

		stranger := e.f.AddEntity(testStranger, testA)
		old := e.rp.Chain(testA)

		_, err := e.resolveWith(t, []string{"a.b.c"})
		require.NoError(t, err)
		lost.require(t, `the 'trust_chain' of the request for the Federation Entity "https://rp.example" is not used`)

		_, err = e.resolveWith(t, stranger.Chain(testA))
		require.NoError(t, err)
		lost.require(t, `it begins at "https://stranger.example"`)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
		lost.require(t)

		_, err = e.resolveWith(t, old)
		require.NoError(t, err)
		lost.require(t, "is older than that of the stored registration")

		// The Trust Chain of the stored registration itself is not one which is ignored.
		_, err = e.resolveWith(t, e.record(t, testRP).TrustChain)
		require.NoError(t, err)
		lost.require(t)
	})

	t.Run("ShouldReportATrustMarkWhichDidNotValidate", func(t *testing.T) {
		e, lost := setup(t)

		other := e.f.AddEntity("https://marks.example", testA)

		e.setMarks(testMark(t, e.f, other, testRP, testMarkType, time.Hour), e.mark(t, testMarkType+"/2", time.Hour))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, []string{testMarkType + "/2"}, e.markTypes())
		lost.require(t, `the Trust Mark of the type "https://marks.example/certified" of the Federation Entity "https://rp.example" is not valid`)
	})

	t.Run("ShouldReportATrustMarkWhichCouldNotBeValidated", func(t *testing.T) {
		e, lost := setup(t, func(e *testEnv) {
			e.config.TrustMarks.Status = testStatus{err: errors.New("no answer")}
		})

		e.setMarks(e.mark(t, testMarkType, 0))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.Empty(t, e.markTypes())
		lost.require(t, "could not be validated")
	})

	t.Run("ShouldReportWithoutACollector", func(t *testing.T) {
		e, lost := setup(t)

		other := e.f.AddEntity("https://marks.example", testA)

		e.setMarks(testMark(t, e.f, other, testRP, testMarkType, time.Hour))

		chain, err := e.config.Chains.ValidateTrustChain(e.rp.Chain(testA))
		require.NoError(t, err)

		_, err = e.resolver.register(t.Context(), &admission{chain: chain, registrationType: "automatic", methods: DefaultTokenEndpointAuthMethods})
		require.NoError(t, err)
		lost.require(t, "is not valid or could not be validated")
	})

	t.Run("ShouldQuoteTextWhichTheSenderChose", func(t *testing.T) {
		cause := errors.New("a\nforged")

		err := errMark(testRP, testMarkType, cause)
		require.ErrorIs(t, err, cause)
		assert.Contains(t, err.Error(), `"a\nforged"`)

		e, lost := setup(t)

		other := e.f.AddEntity("https://marks.example", testA)

		e.rp.SetClaim("trust_marks", []any{map[string]any{"trust_mark_type": "a\nforged", "trust_mark": testMark(t, e.f, other, testRP, "a\nforged", time.Hour)}})

		_, err = e.resolve(t)
		require.NoError(t, err)

		lost.require(t, `a\nforged`)
		assert.NotContains(t, lost.last.Error(), "\n")

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.refuse = errors.New("a\nforged")

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		require.Eventually(t, func() bool { return lost.count() == 2 }, time.Second, time.Millisecond)

		for _, err = range lost.take() {
			assert.Contains(t, err.Error(), `a\nforged`)
			assert.NotContains(t, err.Error(), "\n")
		}
	})

	t.Run("ShouldNotDeleteARegistration", func(t *testing.T) {
		e, lost := setup(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.f.Fail(testHostRP, http.StatusNotFound)
		e.fault("delete", errors.New("the storage failed"))

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		lost.require(t)
		assert.Zero(t, e.config.Storage.(*faultyStorage).deletes.Load())
	})

	t.Run("ShouldReportAnEntityConfigurationWhichCouldNotBeUsedForAnUpdate", func(t *testing.T) {
		e, lost := setup(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.f.Fail(testHostRP, http.StatusServiceUnavailable)

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
		lost.require(t, "the one of the 'trust_chain' is used")
		assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
	})

	t.Run("ShouldReportAPruneWhichFailed", func(t *testing.T) {
		e, lost := setup(t, func(e *testEnv) { e.fault("prune", errors.New("the storage failed")) })

		_, err := e.resolve(t)
		require.NoError(t, err)
		lost.require(t, "the storage failed")
	})

	t.Run("ShouldNotLetTheHookBreakARequest", func(t *testing.T) {
		release := make(chan struct{})

		defer close(release)

		var calls atomic.Int64

		for _, hook := range []func(ctx context.Context, err error){
			func(context.Context, error) {
				calls.Add(1)

				panic("the hook failed")
			},
			func(context.Context, error) {
				calls.Add(1)

				<-release
			},
		} {
			calls.Store(0)

			e := newTestEnv(t, func(e *testEnv) { e.config.OnError = hook })

			other := e.f.AddEntity("https://marks.example", testA)

			e.setMarks(testMark(t, e.f, other, testRP, testMarkType, time.Hour))

			// The hook is called after the resolution ended, and holds none of the limits.
			_, err := e.resolve(t)
			require.NoError(t, err)

			require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)

			require.Eventually(t, func() bool {
				e.resolver.limits.mu.Lock()
				defer e.resolver.limits.mu.Unlock()

				return e.resolver.limits.active == 0
			}, time.Second, time.Millisecond)
		}

		e := newTestEnv(t, func(e *testEnv) { e.config.OnError = func(context.Context, error) { panic("the hook failed") } })

		_, err := e.resolveWith(t, []string{"a.b.c"})
		require.NoError(t, err)
	})

	t.Run("ShouldReportTheServerErrorOfAHookWhichPanicsDuringAnUpdate", func(t *testing.T) {
		e, lost := setup(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		e.mu.Lock()
		e.hook = func(*federation.TrustChain) { panic("the policy failed") }
		e.mu.Unlock()

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
		lost.require(t, "the policy failed")
	})
}

// testErrors receives the errors of Config.OnError.
type testErrors struct {
	mu   sync.Mutex
	errs []error
	last error
}

func (l *testErrors) add(_ context.Context, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.errs = append(l.errs, err)
}

// require takes the errors which were received, of which each has its text in the order of want.
func (l *testErrors) require(t *testing.T, want ...string) {
	t.Helper()

	if len(want) == 0 {
		time.Sleep(10 * time.Millisecond)
	} else {
		require.Eventually(t, func() bool { return l.count() >= len(want) }, time.Second, time.Millisecond)
	}

	errs := l.take()

	require.Len(t, errs, len(want), "%v", errs)

	for i, text := range want {
		require.ErrorContains(t, errs[i], text)

		l.last = errs[i]
	}
}

func (l *testErrors) count() (count int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.errs)
}

func (l *testErrors) take() (errs []error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	errs, l.errs = l.errs, nil

	return errs
}
