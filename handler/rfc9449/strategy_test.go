// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestValidateDPoPProofAcceptsConfiguredTokenURL(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "alt-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://op/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "http://internal:8080/token", raw, false, "", "https://op/token")
	require.NoError(t, err)
}

func TestValidateDPoPProofRejectsUnconfiguredURL(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "alt-2", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://op/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "http://internal:8080/token", raw, false, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
	assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, "does not match the request URI")
}

func TestHandlerBindAccessRequestAcceptsConfiguredTokenURL(t *testing.T) {
	h, cfg := newTestHandler(false)
	cfg.urls = oauth2.EndpointURLs{Token: "https://op/token", MutualTLSAliases: oauth2.RFC8705MutualTLSEndpointAliases{Token: "https://mtls.op/token"}}

	for _, htu := range []string{"https://op/token", "https://mtls.op/token"} {
		raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
			jwt.ClaimJWTID: "bind-" + htu, jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: htu, jwt.ClaimIssuedAt: time.Now().Unix(),
		})

		ar := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
		ar.Client = &oauth2.DefaultClient{}

		require.NoError(t, h.BindAccessRequest(ctxWithDPoP("http://internal:8080/token", raw), ar), htu)
	}
}

func TestStrategyValidateProofAcceptsMatchingMethodURL(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "j1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)
}

func TestStrategyValidateProofIssuedAtWindow(t *testing.T) {
	const (
		skew     = 30 * time.Second
		lifespan = 15 * time.Second
	)

	testCases := []struct {
		name    string
		offset  time.Duration
		pattern string
	}{
		{name: "ShouldAcceptWellWithinTheSkewAhead", offset: 10 * time.Second},
		{name: "ShouldAcceptAtTheSkewAhead", offset: skew - time.Second},
		{
			name:    "ShouldRejectBeyondTheSkewAhead",
			offset:  skew + 5*time.Second,
			pattern: `^The DPoP proof is missing or invalid\. The DPoP proof 'iat' claim is outside of the acceptable time window\. The proof was issued at '[^']+', which is further into the future than the permitted clock skew of 30s allows\.$`,
		},
		{name: "ShouldAcceptWithinTheLifespan", offset: -10 * time.Second},
		{name: "ShouldAcceptPastTheLifespanButWithinTheSkew", offset: -(lifespan + 10*time.Second)},
		{name: "ShouldAcceptJustInsideTheOuterBound", offset: -(lifespan + skew - 5*time.Second)},
		{
			name:    "ShouldRejectBeyondTheLifespanPlusSkew",
			offset:  -(lifespan + skew + 5*time.Second),
			pattern: `^The DPoP proof is missing or invalid\. The DPoP proof 'iat' claim is outside of the acceptable time window\. The proof was issued at '[^']+' and expired at '[^']+', being its lifespan of 15s plus the permitted clock skew of 30s\.$`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := storage.NewMemoryStore()
			s := NewDefaultStrategy(&testStrategyConfig{algs: []string{"ES256"}, skew: skew, lifespan: lifespan, nonceExp: time.Minute}, store)

			raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
				jwt.ClaimJWTID: "window-" + tc.name, jwt.ClaimHTTPMethod: http.MethodPost,
				jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Add(tc.offset).Unix(),
			})

			_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)

			if tc.pattern == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
			assert.Regexp(t, tc.pattern, oauth2.ErrorToDebugRFC6749Error(err).Error())
		})
	}

	t.Run("ShouldNotLetTheLifespanWidenTheFutureBound", func(t *testing.T) {
		s := NewDefaultStrategy(&testStrategyConfig{algs: []string{"ES256"}, skew: skew, lifespan: time.Hour, nonceExp: time.Minute}, storage.NewMemoryStore())

		raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
			jwt.ClaimJWTID: "window-future", jwt.ClaimHTTPMethod: http.MethodPost,
			jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Add(skew + 5*time.Second).Unix(),
		})

		_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)

		require.Error(t, err)
		assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
		assert.Regexp(t, `^The DPoP proof is missing or invalid\. The DPoP proof 'iat' claim is outside of the acceptable time window\. The proof was issued at '[^']+', which is further into the future than the permitted clock skew of 30s allows\.$`, oauth2.ErrorToDebugRFC6749Error(err).Error())
	})
}

func TestStrategyValidateProofTimeFunc(t *testing.T) {
	const (
		skew     = 30 * time.Second
		lifespan = 15 * time.Second
	)

	// issued is far from the real time, so only a strategy whose clock is set to it can accept a proof issued then.
	issued := time.Unix(1_700_000_000, 0)

	const expired = `^The DPoP proof is missing or invalid\. The DPoP proof 'iat' claim is outside of the acceptable time window\. The proof was issued at '2023-11-14T22:13:20Z' and expired at '2023-11-14T22:14:05Z', being its lifespan of 15s plus the permitted clock skew of 30s\.$`

	testCases := []struct {
		name    string
		timef   func() time.Time
		pattern string
	}{
		{
			name:  "ShouldAcceptAtTheSetInstant",
			timef: func() time.Time { return issued },
		},
		{
			name:    "ShouldRejectBeyondTheLifespanPlusSkewOfTheSetInstant",
			timef:   func() time.Time { return issued.Add(lifespan + skew + 5*time.Second) },
			pattern: expired,
		},
		{
			name:    "ShouldRejectAgainstTheRealClockWhenUnset",
			pattern: expired,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewDefaultStrategy(&testStrategyConfig{algs: []string{"ES256"}, skew: skew, lifespan: lifespan, nonceExp: time.Minute}, storage.NewMemoryStore())
			s.TimeFunc = tc.timef

			raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
				jwt.ClaimJWTID: "timef-" + tc.name, jwt.ClaimHTTPMethod: http.MethodPost,
				jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: issued.Unix(),
			})

			_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)

			if tc.pattern == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
			assert.Regexp(t, tc.pattern, oauth2.ErrorToDebugRFC6749Error(err).Error())
		})
	}
}

func TestStrategyValidateProofTimeFuncReplay(t *testing.T) {
	// issued is far behind the real time, so a store judging the replay marker on the real clock sees it expired.
	issued := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return issued }

	store := storage.NewMemoryStore()
	store.Clock = clock

	s := NewDefaultStrategy(&testStrategyConfig{algs: []string{"ES256"}, skew: 30 * time.Second, lifespan: 15 * time.Second, nonceExp: time.Minute}, store)
	s.TimeFunc = clock

	raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "timef-replay-1", jwt.ClaimHTTPMethod: http.MethodPost,
		jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: issued.Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)

	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The DPoP proof has already been used.")
}

func TestStrategyValidateProofReplayMarkerCoversTheWholeWindow(t *testing.T) {
	s := NewDefaultStrategy(&testStrategyConfig{
		algs: []string{"ES256"}, skew: 30 * time.Second, lifespan: 15 * time.Second, nonceExp: time.Minute,
	}, storage.NewMemoryStore())

	raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "early-1", jwt.ClaimHTTPMethod: http.MethodPost,
		jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Add(25 * time.Second).Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)

	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The DPoP proof has already been used.")
}

func TestStrategyValidateProofReplay(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)
	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "replay-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
}

func TestStrategyValidateProofReplayWithMemoryStoreIsNotScopedToTheProofKey(t *testing.T) {
	s, _ := newTestStrategy()

	claims := map[string]any{
		jwt.ClaimJWTID: "shared-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	}

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, claims), false)
	require.NoError(t, err)

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, claims), false)
	assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
}

func TestStrategyValidateProofReplayIsScopedToTheTargetURI(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "per-uri-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)

	raw = signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "per-uri-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/introspect", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/introspect", raw, false)
	require.NoError(t, err)
}

func TestStrategyValidateProofReplayIsScopedToTheMethod(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "per-method-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)

	raw = signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "per-method-1", jwt.ClaimHTTPMethod: http.MethodGet, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodGet, "https://as.example.com/token", raw, false)
	require.NoError(t, err)
}

func TestStrategyValidateProofReplayWithMemoryStoreIsNotScopedToTheNonce(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	first, err := s.NewDPoPNonce(context.Background())
	require.NoError(t, err)

	second, err := s.NewDPoPNonce(context.Background())
	require.NoError(t, err)

	claims := func(nonce string) map[string]any {
		return map[string]any{
			jwt.ClaimJWTID: "per-nonce-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token",
			jwt.ClaimIssuedAt: time.Now().Unix(), jwt.ClaimNonce: nonce,
		}
	}

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", signProof(t, key, jwt.JSONWebTokenTypeDPoP, claims(first)), true)
	require.NoError(t, err)

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", signProof(t, key, jwt.JSONWebTokenTypeDPoP, claims(second)), true)
	assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)

	fresh := claims(second)
	fresh[jwt.ClaimJWTID] = "per-nonce-2"

	_, err = s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", signProof(t, key, jwt.JSONWebTokenTypeDPoP, fresh), true)
	require.NoError(t, err)
}

func TestStrategyReplayMarkerCoversFullIATWindow(t *testing.T) {
	s, store := newTestStrategy()
	key := newTestProofKey(t)

	iat := time.Now().Add(30 * time.Second)
	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "future-iat", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: iat.Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	require.NoError(t, err)

	exp, ok := store.DPoPProofJTIs[storage.DPoPProofMarker{JTI: "future-iat", Method: http.MethodPost, URL: "https://as.example.com/token"}]
	require.True(t, ok, "the proof jti was never recorded as used")

	wantMin := time.Unix(iat.Unix(), 0).Add(time.Minute)
	assert.Falsef(t, exp.Before(wantMin), "replay marker expiry %s is before the end of the iat acceptance window %s", exp, wantMin)
}

func TestStrategyNonceLifecycle(t *testing.T) {
	s, _ := newTestStrategy()

	nonce, err := s.NewDPoPNonce(context.Background())
	require.NoError(t, err)
	assert.NotEmpty(t, nonce)

	require.NoError(t, s.ValidateDPoPNonce(context.Background(), nonce))
	assert.ErrorIs(t, s.ValidateDPoPNonce(context.Background(), "not-a-nonce"), oauth2.ErrUseDPoPNonce)
}

func TestStrategyRequireNonce(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)
	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "nn-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, true)
	assert.ErrorIs(t, err, oauth2.ErrUseDPoPNonce)
}

func TestStrategyValidateProofRejects(t *testing.T) {
	testCases := []struct {
		name   string
		method string
		url    string
		htm    string
		htu    string
		iat    int64
	}{
		{
			name:   "MethodMismatch",
			method: http.MethodGet,
			url:    "https://as.example.com/token",
			htm:    http.MethodPost,
			htu:    "https://as.example.com/token",
			iat:    time.Now().Unix(),
		},
		{
			name:   "MethodCaseMismatch",
			method: http.MethodPost,
			url:    "https://as.example.com/token",
			htm:    "post",
			htu:    "https://as.example.com/token",
			iat:    time.Now().Unix(),
		},
		{
			name:   "HTUMismatch",
			method: http.MethodPost,
			url:    "https://as.example.com/token",
			htm:    http.MethodPost,
			htu:    "https://as.example.com/other",
			iat:    time.Now().Unix(),
		},
		{
			name:   "HTUEncodedSlashNotConflated",
			method: http.MethodPost,
			url:    "https://as.example.com/a/b",
			htm:    http.MethodPost,
			htu:    "https://as.example.com/a%2Fb",
			iat:    time.Now().Unix(),
		},
		{
			name:   "HTURelative",
			method: http.MethodPost,
			url:    "https://as.example.com/token",
			htm:    http.MethodPost,
			htu:    "/token",
			iat:    time.Now().Unix(),
		},
		{
			name:   "HTUDotSegmentsResolveElsewhere",
			method: http.MethodPost,
			url:    "https://as.example.com/token",
			htm:    http.MethodPost,
			htu:    "https://as.example.com/token/../admin",
			iat:    time.Now().Unix(),
		},
		{
			name:   "IATInPast",
			method: http.MethodPost,
			url:    "https://as.example.com/token",
			htm:    http.MethodPost,
			htu:    "https://as.example.com/token",
			iat:    time.Now().Add(-time.Hour).Unix(),
		},
		{
			name:   "IATInFuture",
			method: http.MethodPost,
			url:    "https://as.example.com/token",
			htm:    http.MethodPost,
			htu:    "https://as.example.com/token",
			iat:    time.Now().Add(time.Hour).Unix(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newTestStrategy()
			key := newTestProofKey(t)

			raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
				jwt.ClaimJWTID: tc.name, jwt.ClaimHTTPMethod: tc.htm, jwt.ClaimHTTPURI: tc.htu, jwt.ClaimIssuedAt: tc.iat,
			})

			_, err := s.ValidateDPoPProof(context.Background(), tc.method, tc.url, raw, false)
			assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
		})
	}
}

func TestStrategyValidateProofAcceptsDefaultPortEquivalence(t *testing.T) {
	s, _ := newTestStrategy()
	key := newTestProofKey(t)

	raw := signProof(t, key, jwt.JSONWebTokenTypeDPoP, map[string]any{
		jwt.ClaimJWTID: "port-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com:443/token", jwt.ClaimIssuedAt: time.Now().Unix(),
	})

	_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, "https://as.example.com/token", raw, false)
	assert.NoError(t, err)
}

func TestStrategyValidateProofAcceptsNormalizedEquivalence(t *testing.T) {
	testCases := []struct {
		name string
		url  string
		htu  string
	}{
		{
			name: "UppercaseSchemeAndHost",
			url:  "https://as.example.com/token",
			htu:  "HTTPS://AS.EXAMPLE.COM/token",
		},
		{
			name: "UnreservedPercentEncoding",
			url:  "https://as.example.com/~token",
			htu:  "https://as.example.com/%7Etoken",
		},
		{
			name: "PercentEncodingCase",
			url:  "https://as.example.com/a%2Fb",
			htu:  "https://as.example.com/a%2fb",
		},
		{
			name: "DotSegments",
			url:  "https://as.example.com/token",
			htu:  "https://as.example.com/admin/../token",
		},
		{
			name: "EmptyPath",
			url:  "https://as.example.com/",
			htu:  "https://as.example.com",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newTestStrategy()

			raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
				jwt.ClaimJWTID: tc.name, jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: tc.htu, jwt.ClaimIssuedAt: time.Now().Unix(),
			})

			_, err := s.ValidateDPoPProof(context.Background(), http.MethodPost, tc.url, raw, false)
			assert.NoError(t, err)
		})
	}
}

func TestStrategyValidateProofAgainstReconstructedRequestURI(t *testing.T) {
	newRequest := func(t *testing.T, target string) *http.Request {
		u, err := url.Parse(target)
		require.NoError(t, err)

		return &http.Request{Method: http.MethodPost, Header: http.Header{}, URL: u, Host: "as.example.com", TLS: &tls.ConnectionState{}}
	}

	t.Run("Matches", func(t *testing.T) {
		s, _ := newTestStrategy()
		r := newRequest(t, "https://as.example.com/token")

		raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
			jwt.ClaimJWTID: "req-1", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
		})

		_, err := s.ValidateDPoPProof(context.Background(), r.Method, requestURL(r), raw, false)
		assert.NoError(t, err)
	})

	t.Run("RejectsEncodedDelimiterSmuggledIntoThePath", func(t *testing.T) {
		s, _ := newTestStrategy()
		r := newRequest(t, "https://as.example.com/token%3Fx=1")

		raw := signProof(t, newTestProofKey(t), jwt.JSONWebTokenTypeDPoP, map[string]any{
			jwt.ClaimJWTID: "req-2", jwt.ClaimHTTPMethod: http.MethodPost, jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Unix(),
		})

		_, err := s.ValidateDPoPProof(context.Background(), r.Method, requestURL(r), raw, false)
		assert.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
	})
}

func TestStrategyValidateProofFAPI2SecurityProfileClient(t *testing.T) {
	testCases := []struct {
		name   string
		alg    jose.SignatureAlgorithm
		skew   time.Duration
		offset time.Duration
		client oauth2.Client
		err    string
	}{
		{name: "ShouldAcceptES384WithoutAClient", alg: jose.ES384, skew: 30 * time.Second},
		{name: "ShouldAcceptES384FromAnotherClient", alg: jose.ES384, skew: 30 * time.Second, client: &oauth2.DefaultClient{}},
		{name: "ShouldAcceptES256FromAFAPI2Client", alg: jose.ES256, skew: 30 * time.Second, client: newTestFAPI2Client()},
		{name: "ShouldRejectES384FromAFAPI2Client", alg: jose.ES384, skew: 30 * time.Second, client: newTestFAPI2Client(), err: "The DPoP proof could not be parsed"},
		{name: "ShouldAcceptTheFarFutureFromAnotherClient", alg: jose.ES256, skew: 5 * time.Minute, offset: 2 * time.Minute, client: &oauth2.DefaultClient{}},
		{name: "ShouldRejectTheFarFutureFromAFAPI2Client", alg: jose.ES256, skew: 5 * time.Minute, offset: 2 * time.Minute, client: newTestFAPI2Client(), err: "the permitted clock skew of 1m0s"},
		{name: "ShouldRejectTheNearFutureFromAnotherClient", alg: jose.ES256, skew: time.Second, offset: 6 * time.Second, client: &oauth2.DefaultClient{}, err: "the permitted clock skew of 1s"},
		{name: "ShouldAcceptTheNearFutureFromAFAPI2Client", alg: jose.ES256, skew: time.Second, offset: 6 * time.Second, client: newTestFAPI2Client()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewDefaultStrategy(&testStrategyConfig{algs: []string{"ES256", "ES384"}, skew: tc.skew, lifespan: time.Minute, nonceExp: time.Minute}, storage.NewMemoryStore())

			raw := signProof(t, newTestProofKeyWithAlgorithm(t, tc.alg), jwt.JSONWebTokenTypeDPoP, map[string]any{
				jwt.ClaimJWTID: "fapi2-" + tc.name, jwt.ClaimHTTPMethod: http.MethodPost,
				jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: time.Now().Add(tc.offset).Unix(),
			})

			_, err := s.ValidateDPoPProof(oauth2.NewDPoPProofClientContext(t.Context(), tc.client), http.MethodPost, "https://as.example.com/token", raw, false)

			if tc.err == "" {
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			require.ErrorIs(t, err, oauth2.ErrInvalidDPoPProof)
			assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), tc.err)
		})
	}
}

func TestStrategyValidateProofReplayMarkerOutlivesEveryClientWindow(t *testing.T) {
	testCases := []struct {
		name     string
		skew     time.Duration
		client   oauth2.Client
		expected time.Duration
	}{
		{name: "ShouldKeepTheConfiguredWindowForAnotherClient", skew: 5 * time.Minute, client: &oauth2.DefaultClient{}, expected: 6 * time.Minute},
		{name: "ShouldKeepTheConfiguredWindowForAFAPI2Client", skew: 5 * time.Minute, client: newTestFAPI2Client(), expected: 6 * time.Minute},
		{name: "ShouldKeepTheFAPI2WindowForAnotherClient", skew: time.Second, client: &oauth2.DefaultClient{}, expected: time.Minute + oauth2.FAPI2SecurityProfileMinimumClockSkew},
		{name: "ShouldKeepTheRaisedWindowForAFAPI2Client", skew: time.Second, client: newTestFAPI2Client(), expected: time.Minute + oauth2.FAPI2SecurityProfileMinimumClockSkew},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingReplayStore{MemoryStore: storage.NewMemoryStore()}
			s := NewDefaultStrategy(&testStrategyConfig{algs: []string{"ES256"}, skew: tc.skew, lifespan: time.Minute, nonceExp: time.Minute}, store)

			iat := time.Now().Truncate(time.Second)

			raw := signProof(t, newTestProofKeyWithAlgorithm(t, jose.ES256), jwt.JSONWebTokenTypeDPoP, map[string]any{
				jwt.ClaimJWTID: "marker-" + tc.name, jwt.ClaimHTTPMethod: http.MethodPost,
				jwt.ClaimHTTPURI: "https://as.example.com/token", jwt.ClaimIssuedAt: iat.Unix(),
			})

			_, err := s.ValidateDPoPProof(oauth2.NewDPoPProofClientContext(t.Context(), tc.client), http.MethodPost, "https://as.example.com/token", raw, false)
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			assert.True(t, iat.Add(tc.expected).Equal(store.expires), "expected %s, got %s", iat.Add(tc.expected), store.expires)
		})
	}
}

type recordingReplayStore struct {
	*storage.MemoryStore

	expires time.Time
}

func (s *recordingReplayStore) CheckAndSetDPoPProofUsed(ctx context.Context, jti, jkt, nonce, htm, htu string, expires time.Time) (used bool, err error) {
	s.expires = expires

	return s.MemoryStore.CheckAndSetDPoPProofUsed(ctx, jti, jkt, nonce, htm, htu, expires)
}

func newTestFAPI2Client() *oauth2.DefaultRegisteredClient {
	return &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "fapi2"}, FAPI2SecurityProfile: true}
}

func newTestProofKeyWithAlgorithm(t *testing.T, alg jose.SignatureAlgorithm) *jose.JSONWebKey {
	t.Helper()

	curve := elliptic.P256()

	if alg == jose.ES384 {
		curve = elliptic.P384()
	}

	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	return &jose.JSONWebKey{Key: priv, Algorithm: string(alg)}
}

func newTestStrategy() (*DefaultStrategy, *storage.MemoryStore) {
	store := storage.NewMemoryStore()
	cfg := &testStrategyConfig{algs: []string{"ES256"}, skew: time.Minute, lifespan: time.Minute, nonceExp: time.Minute}

	return NewDefaultStrategy(cfg, store), store
}

type testStrategyConfig struct {
	algs      []string
	skew      time.Duration
	lifespan  time.Duration
	nonceExp  time.Duration
	stateless bool
	secret    []byte
	rotated   [][]byte
}

func (c *testStrategyConfig) GetDPoPAllowedJWSAlgorithms(context.Context) []string { return c.algs }

func (c *testStrategyConfig) GetDPoPClockSkew(context.Context) time.Duration { return c.skew }

func (c *testStrategyConfig) GetDPoPProofLifespan(context.Context) time.Duration { return c.lifespan }

func (c *testStrategyConfig) GetDPoPNonceLifespan(context.Context) time.Duration { return c.nonceExp }

func (c *testStrategyConfig) GetDPoPNonceStateless(context.Context) bool { return c.stateless }

func (c *testStrategyConfig) GetGlobalSecret(context.Context) ([]byte, error) { return c.secret, nil }

func (c *testStrategyConfig) GetRotatedGlobalSecrets(context.Context) ([][]byte, error) {
	return c.rotated, nil
}

var _ = jose.ES256
