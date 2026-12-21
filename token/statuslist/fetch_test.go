// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPFetcher(t *testing.T) {
	var (
		requests atomic.Int64
		accept   atomic.Value
		method   atomic.Value
	)

	other := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", MediaType)
		_, _ = rw.Write([]byte("other.token.value"))
	}))
	t.Cleanup(other.Close)

	plain := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		rw.Header().Set("Content-Type", MediaType)
		_, _ = rw.Write([]byte("plain.token.value"))
	}))
	t.Cleanup(plain.Close)

	mux := http.NewServeMux()

	mux.HandleFunc("/ok", func(rw http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		accept.Store(r.Header.Get("Accept"))
		method.Store(r.Method)
		rw.Header().Set("Content-Type", MediaType)
		_, _ = rw.Write([]byte("header.payload.signature"))
	})
	mux.HandleFunc("/params", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "Application/StatusList+JWT; charset=utf-8")
		_, _ = rw.Write([]byte("header.payload.signature"))
	})
	mux.HandleFunc("/max", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", MediaType)
		_, _ = rw.Write([]byte(strings.Repeat("a", DefaultMaxFetchBytes)))
	})
	mux.HandleFunc("/large", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", MediaType)
		_, _ = rw.Write([]byte(strings.Repeat("a", DefaultMaxFetchBytes+1)))
	})
	mux.HandleFunc("/json", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte("{}"))
	})
	mux.HandleFunc("/cwt", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/statuslist+cwt")
		_, _ = rw.Write([]byte{0xd2})
	})
	mux.HandleFunc("/notype", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header()["Content-Type"] = nil
		_, _ = rw.Write([]byte("header.payload.signature"))
	})
	mux.HandleFunc("/badtype", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/statuslist+jwt; =")
		_, _ = rw.Write([]byte("header.payload.signature"))
	})
	mux.HandleFunc("/missing", func(rw http.ResponseWriter, _ *http.Request) {
		http.Error(rw, "not found", http.StatusNotFound)
	})
	mux.HandleFunc("/error", func(rw http.ResponseWriter, _ *http.Request) {
		http.Error(rw, "error", http.StatusInternalServerError)
	})
	mux.HandleFunc("/notmodified", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNotModified)
	})
	mux.HandleFunc("/other", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, other.URL+"/token", http.StatusFound)
	})
	mux.HandleFunc("/relative", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Location", "ok")
		rw.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/plain", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, plain.URL+"/token", http.StatusFound)
	})
	mux.HandleFunc("/nolocation", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/badlocation", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Location", "https://exa mple.com/%zz")
		rw.WriteHeader(http.StatusFound)
	})

	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		mux.HandleFunc("/code/"+strconv.Itoa(code), func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "/ok", code)
		})
	}

	mux.HandleFunc("/hop/1", func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/hop/2", http.StatusFound) })
	mux.HandleFunc("/hop/2", func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/hop/3", http.StatusFound) })
	mux.HandleFunc("/hop/3", func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/hop/0", func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/hop/1", http.StatusFound) })

	var loops atomic.Int64

	mux.HandleFunc("/loop", func(rw http.ResponseWriter, r *http.Request) {
		loops.Add(1)
		http.Redirect(rw, r, "/loop", http.StatusFound)
	})

	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	client := server.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	fetcher := &HTTPFetcher{Client: client}

	compact, err := fetcher.FetchStatusListToken(t.Context(), server.URL+"/ok")
	require.NoError(t, err)
	assert.Equal(t, "header.payload.signature", compact)
	assert.Equal(t, MediaType, accept.Load())
	assert.Equal(t, http.MethodGet, method.Load())

	testCases := []struct {
		name     string
		path     string
		expected string
	}{
		{"ShouldAcceptMediaTypeParameters", "/params", "header.payload.signature"},
		{"ShouldAcceptMaxBytes", "/max", strings.Repeat("a", DefaultMaxFetchBytes)},
		{"ShouldFollowRedirectToOtherHost", "/other", "other.token.value"},
		{"ShouldResolveRelativeLocation", "/relative", "header.payload.signature"},
		{"ShouldFollowThreeRedirects", "/hop/1", "header.payload.signature"},
		{"ShouldFollow301", "/code/301", "header.payload.signature"},
		{"ShouldFollow302", "/code/302", "header.payload.signature"},
		{"ShouldFollow303", "/code/303", "header.payload.signature"},
		{"ShouldFollow307", "/code/307", "header.payload.signature"},
		{"ShouldFollow308", "/code/308", "header.payload.signature"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := fetcher.FetchStatusListToken(t.Context(), server.URL+tc.path)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, compact)
		})
	}

	rejects := []struct {
		name string
		uri  string
	}{
		{"ShouldRejectNotFound", server.URL + "/missing"},
		{"ShouldRejectServerError", server.URL + "/error"},
		{"ShouldRejectNotModified", server.URL + "/notmodified"},
		{"ShouldRejectJSON", server.URL + "/json"},
		{"ShouldRejectCWT", server.URL + "/cwt"},
		{"ShouldRejectMissingContentType", server.URL + "/notype"},
		{"ShouldRejectMalformedContentType", server.URL + "/badtype"},
		{"ShouldRejectOversizedBody", server.URL + "/large"},
		{"ShouldRejectRedirectToHTTP", server.URL + "/plain"},
		{"ShouldRejectRedirectWithoutLocation", server.URL + "/nolocation"},
		{"ShouldRejectRedirectWithMalformedLocation", server.URL + "/badlocation"},
		{"ShouldRejectFourthRedirect", server.URL + "/hop/0"},
		{"ShouldRejectRelativeURI", "/ok"},
		{"ShouldRejectMalformedURI", "https://exa mple.com/%zz"},
		{"ShouldRejectMissingHost", "https:///ok"},
		{"ShouldRejectUnreachable", "https://127.0.0.1:1/ok"},
	}

	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := fetcher.FetchStatusListToken(t.Context(), tc.uri)
			assert.ErrorIs(t, err, ErrFetch)
			assert.Empty(t, compact)
		})
	}

	t.Run("ShouldRejectHTTPWithoutRequest", func(t *testing.T) {
		before := requests.Load()

		compact, err := fetcher.FetchStatusListToken(t.Context(), plain.URL+"/token")
		assert.ErrorIs(t, err, ErrFetch)
		assert.Empty(t, compact)
		assert.Equal(t, before, requests.Load())
	})

	t.Run("ShouldEndRedirectLoop", func(t *testing.T) {
		loops.Store(0)

		_, err := fetcher.FetchStatusListToken(t.Context(), server.URL+"/loop")
		assert.ErrorIs(t, err, ErrFetch)
		assert.Equal(t, int64(DefaultMaxRedirects+1), loops.Load())
	})

	t.Run("ShouldApplyConfiguredLimits", func(t *testing.T) {
		limited := &HTTPFetcher{Client: client, MaxBytes: 8, MaxRedirects: 1}

		_, err := limited.FetchStatusListToken(t.Context(), server.URL+"/ok")
		assert.ErrorIs(t, err, ErrFetch)

		loops.Store(0)

		_, err = limited.FetchStatusListToken(t.Context(), server.URL+"/loop")
		assert.ErrorIs(t, err, ErrFetch)
		assert.Equal(t, int64(2), loops.Load())

		none := &HTTPFetcher{Client: client, MaxRedirects: -1}

		_, err = none.FetchStatusListToken(t.Context(), server.URL+"/relative")
		assert.ErrorIs(t, err, ErrFetch)
	})

	t.Run("ShouldRejectRedirectFollowedByClient", func(t *testing.T) {
		following := &HTTPFetcher{Client: &http.Client{Transport: server.Client().Transport}}

		compact, err := following.FetchStatusListToken(t.Context(), server.URL+"/relative")
		assert.ErrorIs(t, err, ErrFetch)
		assert.Empty(t, compact)

		compact, err = following.FetchStatusListToken(t.Context(), server.URL+"/ok")
		require.NoError(t, err)
		assert.Equal(t, "header.payload.signature", compact)
	})

	t.Run("ShouldCapMaxBytes", func(t *testing.T) {
		unbounded := &HTTPFetcher{Client: client, MaxBytes: math.MaxInt64}

		compact, err := unbounded.FetchStatusListToken(t.Context(), server.URL+"/ok")
		require.NoError(t, err)
		assert.Equal(t, "header.payload.signature", compact)
	})

	t.Run("ShouldRejectNilClient", func(t *testing.T) {
		_, err := (&HTTPFetcher{}).FetchStatusListToken(t.Context(), server.URL+"/ok")
		assert.ErrorIs(t, err, ErrFetch)

		var nilFetcher *HTTPFetcher

		_, err = nilFetcher.FetchStatusListToken(t.Context(), server.URL+"/ok")
		assert.ErrorIs(t, err, ErrFetch)
	})
}
