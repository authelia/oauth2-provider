// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestHTTPFetcher(t *testing.T) {
	const (
		host     = "entity.example"
		id       = "https://entity.example"
		secret   = "REMOTE-TEXT"
		accepted = "a.b.c"
	)

	status := func(code int) http.HandlerFunc {
		return func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json; note="+secret)
			rw.WriteHeader(code)

			_, _ = rw.Write([]byte(secret))
		}
	}

	body := func(contentType, content string) http.HandlerFunc {
		return func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", contentType)

			_, _ = rw.Write([]byte(content))
		}
	}

	testCases := []struct {
		name     string
		handler  http.HandlerFunc
		limit    int64
		expected string
		err      *federation.Error
	}{
		{"ShouldAcceptEntityStatement", body(federation.MediaTypeEntityStatement, accepted), 0, accepted, nil},
		{"ShouldAcceptContentTypeParameter", body(federation.MediaTypeEntityStatement+"; charset=utf-8", accepted), 0, accepted, nil},
		{"ShouldAcceptBodyOfMaxBodyBytes", body(federation.MediaTypeEntityStatement, strings.Repeat("a", 64)), 64, strings.Repeat("a", 64), nil},
		{"ShouldAcceptBodyOfMaxBodyBytesWhichIsTheLargestInt64", body(federation.MediaTypeEntityStatement, accepted), math.MaxInt64, accepted, nil},
		{"ShouldRefuseJSON", body("application/json", accepted), 0, "", federation.ErrNotFound},
		{"ShouldRefuseJWT", body("application/jwt", accepted), 0, "", federation.ErrNotFound},
		{"ShouldRefuseMissingContentType", body("", accepted), 0, "", federation.ErrNotFound},
		{"ShouldRefuseNotFound", status(http.StatusNotFound), 0, "", federation.ErrNotFound},
		{"ShouldRefuseGone", status(http.StatusGone), 0, "", federation.ErrNotFound},
		{"ShouldRetryLaterBadRequest", status(http.StatusBadRequest), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterUnauthorized", status(http.StatusUnauthorized), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterForbidden", status(http.StatusForbidden), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterMethodNotAllowed", status(http.StatusMethodNotAllowed), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterUnavailableForLegalReasons", status(http.StatusUnavailableForLegalReasons), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterStatusCodeWhichIsNotDefined", status(499), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRefuseNoContent", status(http.StatusNoContent), 0, "", federation.ErrNotFound},
		{"ShouldRetryLaterInternalServerError", status(http.StatusInternalServerError), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterServiceUnavailable", status(http.StatusServiceUnavailable), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterTooManyRequests", status(http.StatusTooManyRequests), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRetryLaterRequestTimeout", status(http.StatusRequestTimeout), 0, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRefuseBodyOverMaxBodyBytes", body(federation.MediaTypeEntityStatement, strings.Repeat("a", 65)), 64, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseBodyOverDefaultMaxBodyBytes", body(federation.MediaTypeEntityStatement, strings.Repeat("a", 65537)), 0, "", federation.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := federationtest.New(t)
			f.Handle(host, tc.handler)

			client := f.HTTPClient()
			client.RetryMax = 3

			fetcher := &federation.HTTPFetcher{Client: client, MaxBodyBytes: tc.limit}

			actual, err := fetcher.EntityConfiguration(t.Context(), id)

			assert.Equal(t, 1, f.Requests(host))
			assert.Equal(t, 3, client.RetryMax)
			assert.Nil(t, client.HTTPClient.CheckRedirect)

			if tc.err == nil {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, actual)

				return
			}

			testAssertError(t, err, tc.err)
			assert.Empty(t, actual)
			assert.NotContains(t, err.Error(), secret)
		})
	}

	t.Run("ShouldRefuseClientWhichConnectsToEveryAddress", func(t *testing.T) {
		for _, fetcher := range []*federation.HTTPFetcher{nil, {}, {Client: &resilient.Client{}}, {Client: resilient.New()}} {
			_, err := fetcher.EntityConfiguration(t.Context(), id)
			testAssertError(t, err, federation.ErrServerError)

			_, err = fetcher.SubordinateStatement(t.Context(), testAnchorID, id+"/fetch", id)
			testAssertError(t, err, federation.ErrServerError)
		}
	})

	t.Run("ShouldRefuseIdentifierBeforeAnyRequest", func(t *testing.T) {
		f := federationtest.New(t)
		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		for _, have := range []string{"http://entity.example", "https://user@entity.example", "https://entity.example#f", "https://entity.example?x=1", "https://", "https://entity.example%E2%80%8B", "entity.example", ""} {
			_, err := fetcher.EntityConfiguration(t.Context(), have)
			testAssertError(t, err, federation.ErrInvalidRequest)

			_, err = fetcher.SubordinateStatement(t.Context(), testAnchorID, id+"/fetch", have)
			testAssertError(t, err, federation.ErrInvalidRequest)
		}

		assert.Equal(t, 0, f.Requests(""))
	})

	t.Run("ShouldRefuseIssuerBeforeAnyRequest", func(t *testing.T) {
		f := federationtest.New(t)
		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		for _, have := range []string{"http://ta.example", "https://user@ta.example", "https://ta.example#f", "https://ta.example?x=1", "ta.example", ""} {
			_, err := fetcher.SubordinateStatement(t.Context(), have, id+"/fetch", id)
			testAssertError(t, err, federation.ErrInvalidRequest)
		}

		assert.Equal(t, 0, f.Requests(""))
	})

	t.Run("ShouldRefuseEndpointBeforeAnyRequest", func(t *testing.T) {
		f := federationtest.New(t)
		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		for _, have := range []string{
			"http://entity.example/fetch", "https://user:pass@entity.example/fetch", "https://entity.example/fetch#f", "https://entity.example/fetch#",
			"https:///fetch", "https://entity.example%E2%80%8B/fetch", "https://[fe80::1%25eth0]/fetch", "HTTPS://entity.example/fetch", "//entity.example/fetch", "/fetch",
			"https://entity.example/fe tch", "",
			"https://entity.example/fetch?sub=https%3A%2F%2Fother.example", "https://entity.example/fetch?a=1&sub", "https://entity.example/fetch?a=1&%73ub=x", "https://entity.example/fetch?s%75b=x&a=1",
			"https://entity.example/fetch?su%62", "https://entity.example/fetch?a b=1", "https://entity.example/fetch?a=%zz", "https://entity.example/fetch?%zz=a", "https://entity.example/fetch?a=\u00e9",
			"https://entity.example:/fetch", "https://entity.example:0/fetch", "https://entity.example:65536/fetch", "https://entity.example:99999999999999999999/fetch",
		} {
			_, err := fetcher.SubordinateStatement(t.Context(), testAnchorID, have, id)
			testAssertError(t, err, federation.ErrInvalidRequest)
		}

		assert.Equal(t, 0, f.Requests(""))
	})

	t.Run("ShouldRequestConfigurationAtWellKnownPath", func(t *testing.T) {
		f := federationtest.New(t)

		var request atomic.Pointer[http.Request]

		f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			request.Store(r)
			body(federation.MediaTypeEntityStatement, accepted)(rw, r)
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		_, err := fetcher.EntityConfiguration(t.Context(), id+"/a/")
		require.NoError(t, err)

		r := request.Load()

		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/a/.well-known/openid-federation", r.URL.RequestURI())
		assert.Equal(t, federation.MediaTypeEntityStatement, r.Header.Get("Accept"))
	})

	t.Run("ShouldRequestSubordinateStatement", func(t *testing.T) {
		testCases := []struct {
			name     string
			endpoint string
			expected string
		}{
			{"ShouldAddQuery", id + "/fetch", "/fetch?sub=https%3A%2F%2Frp.example%2Fa%253Fb"},
			{"ShouldKeepQuery", id + "/fetch?tenant=a%26b&x", "/fetch?tenant=a%26b&x&sub=https%3A%2F%2Frp.example%2Fa%253Fb"},
			{"ShouldKeepQueryWithSemicolonAndParametersWhichAreNotSub", id + "/fetch?a;b=1&nosub=2&subject=3&SUB=4", "/fetch?a;b=1&nosub=2&subject=3&SUB=4&sub=https%3A%2F%2Frp.example%2Fa%253Fb"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				f := federationtest.New(t)

				var request atomic.Pointer[http.Request]

				f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					request.Store(r)
					body(federation.MediaTypeEntityStatement, accepted)(rw, r)
				}))

				fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

				actual, err := fetcher.SubordinateStatement(t.Context(), testAnchorID, tc.endpoint, "https://rp.example/a%3Fb")
				require.NoError(t, err)

				r := request.Load()

				assert.Equal(t, accepted, actual)
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, tc.expected, r.URL.RequestURI())
				assert.Contains(t, r.URL.RawQuery, "sub=https%3A%2F%2Frp.example%2Fa%253Fb")
			})
		}
	})

	t.Run("ShouldNotFollowRedirect", func(t *testing.T) {
		for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			f := federationtest.New(t)

			f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				http.Redirect(rw, r, "https://other.example/statement", code)
			}))
			f.Handle("other.example", body(federation.MediaTypeEntityStatement, accepted))

			client := f.HTTPClient()

			fetcher := &federation.HTTPFetcher{Client: client}

			_, err := fetcher.EntityConfiguration(t.Context(), id)

			testAssertError(t, err, federation.ErrNotFound)
			assert.Equal(t, 1, f.Requests(host))
			assert.Equal(t, 0, f.Requests("other.example"))

			response, err := client.StandardClient().Get(id)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			assert.Equal(t, 1, f.Requests("other.example"))
		}
	})

	t.Run("ShouldNotUseCookieJarOfClient", func(t *testing.T) {
		f := federationtest.New(t)

		var cookies atomic.Int64

		f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			cookies.Add(int64(len(r.Cookies())))

			http.SetCookie(rw, &http.Cookie{Name: "session", Value: "value", Path: "/", Secure: true})
			body(federation.MediaTypeEntityStatement, accepted)(rw, r)
		}))

		jar, err := cookiejar.New(nil)
		require.NoError(t, err)

		client := f.HTTPClient()
		client.HTTPClient.Jar = jar

		fetcher := &federation.HTTPFetcher{Client: client}

		for range 2 {
			_, err = fetcher.EntityConfiguration(t.Context(), id)
			require.NoError(t, err)
		}

		location, err := url.Parse(id)
		require.NoError(t, err)

		assert.Equal(t, int64(0), cookies.Load())
		assert.Empty(t, jar.Cookies(location))
		assert.Same(t, jar, client.HTTPClient.Jar)
	})

	t.Run("ShouldNotRetry", func(t *testing.T) {
		f := federationtest.New(t)
		f.Fail(host, http.StatusServiceUnavailable)

		client := f.HTTPClient()
		client.RetryMax = 4
		client.RetryWaitMin, client.RetryWaitMax = time.Millisecond, time.Millisecond

		fetcher := &federation.HTTPFetcher{Client: client}

		_, err := fetcher.EntityConfiguration(t.Context(), id)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 1, f.Requests(host))

		_, err = client.Get(id)
		assert.Error(t, err)
		assert.Equal(t, 6, f.Requests(host))
	})

	t.Run("ShouldRefuseEndlessBody", func(t *testing.T) {
		f := federationtest.New(t)

		var written atomic.Int64

		f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

			chunk := bytes.Repeat([]byte("a"), 4096)

			for {
				n, err := rw.Write(chunk)
				if err != nil {
					return
				}

				written.Add(int64(n))
			}
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient(), Timeout: time.Minute, MaxBodyBytes: 1024}

		started := time.Now()

		_, err := fetcher.EntityConfiguration(t.Context(), id)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Less(t, time.Since(started), 10*time.Second)
	})

	t.Run("ShouldRefuseCompressedBody", func(t *testing.T) {
		f := federationtest.New(t)

		var compressed bytes.Buffer

		w := gzip.NewWriter(&compressed)

		_, err := w.Write(make([]byte, federation.DefaultMaxBodyBytes+4<<20))
		require.NoError(t, err)
		require.NoError(t, w.Close())
		require.Less(t, compressed.Len(), 1<<20)

		f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)
			rw.Header().Set("Content-Encoding", "gzip")

			_, _ = rw.Write(compressed.Bytes())
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		_, err = fetcher.EntityConfiguration(t.Context(), id)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldReadCompressedBody", func(t *testing.T) {
		f := federationtest.New(t)

		var compressed bytes.Buffer

		w := gzip.NewWriter(&compressed)

		_, err := w.Write([]byte(accepted))
		require.NoError(t, err)
		require.NoError(t, w.Close())

		f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)
			rw.Header().Set("Content-Encoding", "gzip")

			_, _ = rw.Write(compressed.Bytes())
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		actual, err := fetcher.EntityConfiguration(t.Context(), id)

		require.NoError(t, err)
		assert.Equal(t, accepted, actual)
	})

	t.Run("ShouldRetryLaterServerWhichNeverAnswers", func(t *testing.T) {
		f := federationtest.New(t)

		f.Handle(host, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient(), Timeout: 50 * time.Millisecond}

		started := time.Now()

		_, err := fetcher.EntityConfiguration(t.Context(), id)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Less(t, time.Since(started), 10*time.Second)
	})

	t.Run("ShouldRetryLaterBodyWhichNeverEnds", func(t *testing.T) {
		f := federationtest.New(t)

		f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

			_, _ = rw.Write([]byte("a"))

			rw.(http.Flusher).Flush()

			<-r.Context().Done()
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient(), Timeout: 50 * time.Millisecond}

		_, err := fetcher.EntityConfiguration(t.Context(), id)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldRetryLaterBodyWhichEndsAfterTheTimeout", func(t *testing.T) {
		f := federationtest.New(t)

		f.Handle(host, testBody(federation.MediaTypeEntityStatement, "a"))

		fetcher := &federation.HTTPFetcher{Client: testLateClient(f.HTTPClient(), nil), Timeout: 50 * time.Millisecond}

		_, err := fetcher.EntityConfiguration(t.Context(), id)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldReturnContextErrorForBodyWhichEndsAfterTheContext", func(t *testing.T) {
		f := federationtest.New(t)

		f.Handle(host, testBody(federation.MediaTypeEntityStatement, "a"))

		ctx, cancel := context.WithCancel(t.Context())

		_, err := (&federation.HTTPFetcher{Client: testLateClient(f.HTTPClient(), cancel)}).EntityConfiguration(ctx, id)

		testAssertContextError(t, err, context.Canceled)
	})

	t.Run("ShouldReturnContextErrorWithoutCode", func(t *testing.T) {
		f := federationtest.New(t)

		ctx, cancel := context.WithCancel(t.Context())

		f.Handle(host, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			cancel()

			<-r.Context().Done()
		}))

		fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

		_, err := fetcher.EntityConfiguration(ctx, id)

		testAssertContextError(t, err, context.Canceled)
	})
}

func testAssertError(t *testing.T, err error, expected *federation.Error) {
	t.Helper()

	var actual *federation.Error

	require.ErrorAs(t, err, &actual)
	assert.Equal(t, expected.Code, actual.Code, "%v", err)
}

func testAssertContextError(t *testing.T, err, expected error) {
	t.Helper()

	var coded *federation.Error

	require.ErrorIs(t, err, expected)
	assert.NotErrorAs(t, err, &coded)
}

func TestHTTPFetcherBodyLimitOfTheClient(t *testing.T) {
	const (
		host = "entity.example"
		id   = "https://entity.example"
	)

	testCases := []struct {
		name    string
		chunked bool
	}{
		{"ShouldRefuseLengthOverTheLimit", false},
		{"ShouldRefuseBodyOverTheLimit", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := federationtest.New(t)
			f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

				if tc.chunked {
					rw.(http.Flusher).Flush()
				}

				_, _ = rw.Write([]byte("a.b.c"))
			}))

			client := f.HTTPClient()
			client.MaxResponseBodySize = 4

			fetcher := &federation.HTTPFetcher{Client: client}

			actual, err := fetcher.EntityConfiguration(t.Context(), id)

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.ErrorIs(t, err, resilient.ErrBodyTooLarge)
			assert.Empty(t, actual)
		})
	}
}
