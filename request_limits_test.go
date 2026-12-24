// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestRequestMaxLength(t *testing.T) {
	const target = "https://auth.example.com/endpoint"

	testCases := []struct {
		name     string
		limit    func(config *Config) *int
		have     func(ctx context.Context, f *Fosite, r *http.Request) error
		length   int
		expected int
	}{
		{
			name:  "ShouldLimitAuthorize",
			limit: func(config *Config) *int { return &config.AuthorizeRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewAuthorizeRequest(ctx, r)
				return err
			},
			length:   10240,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitPushedAuthorize",
			limit: func(config *Config) *int { return &config.PushedAuthorizeRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewPushedAuthorizeRequest(ctx, r)
				return err
			},
			length:   65536,
			expected: http.StatusRequestEntityTooLarge,
		},
		{
			name:  "ShouldLimitDeviceAuthorize",
			limit: func(config *Config) *int { return &config.DeviceAuthorizeRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewRFC862DeviceAuthorizeRequest(ctx, r)
				return err
			},
			length:   32768,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitDeviceUserAuthorize",
			limit: func(config *Config) *int { return &config.DeviceUserAuthorizeRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewRFC8628UserAuthorizeRequest(ctx, r, &DefaultSession{})
				return err
			},
			length:   8192,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitBackChannelAuthentication",
			limit: func(config *Config) *int { return &config.BackChannelAuthenticationRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewBackChannelAuthenticationRequest(ctx, r, &DefaultSession{})
				return err
			},
			length:   65536,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitAccess",
			limit: func(config *Config) *int { return &config.AccessRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewAccessRequest(ctx, r, &DefaultSession{})
				return err
			},
			length:   65536,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitRevocation",
			limit: func(config *Config) *int { return &config.RevocationRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				return f.NewRevocationRequest(ctx, r)
			},
			length:   32768,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitIntrospection",
			limit: func(config *Config) *int { return &config.IntrospectionRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewIntrospectionRequest(ctx, r, &DefaultSession{})
				return err
			},
			length:   32768,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitUserInfo",
			limit: func(config *Config) *int { return &config.UserinfoRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewUserinfoRequest(ctx, r, &DefaultSession{})
				return err
			},
			length:   16384,
			expected: http.StatusBadRequest,
		},
		{
			name:  "ShouldLimitRPInitiatedLogout",
			limit: func(config *Config) *int { return &config.RPInitiatedLogoutRequestMaxLength },
			have: func(ctx context.Context, f *Fosite, r *http.Request) error {
				_, err := f.NewRPInitiatedLogoutRequest(ctx, r)
				return err
			},
			length:   16384,
			expected: http.StatusBadRequest,
		},
	}

	body := func(n int) string { return "x=" + strings.Repeat("a", n-2) }

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			call := func(config *Config, r *http.Request) error {
				return tc.have(t.Context(), &Fosite{Store: storage.NewMemoryStore(), Config: config}, r)
			}

			const hintEncoding = "The request query has a character which must be percent-encoded."

			assert.Equal(t, hintEncoding, requestLimitHint(call(&Config{}, newFormRequest(target+"?x={}", "x=a"))))
			assert.NotEqual(t, hintEncoding, requestLimitHint(call(&Config{DisableRequestQueryEncodingValidation: true}, newFormRequest(target+"?x={}", "x=a"))))

			const hintStrict = "The request query is not encoded in the 'application/x-www-form-urlencoded' format."

			assert.NotEqual(t, hintStrict, requestLimitHint(call(&Config{}, newFormRequest(target+"?x=:", "x=a"))))
			assert.Equal(t, hintStrict, requestLimitHint(call(&Config{EnforceStrictRequestQueryEncodingValidation: true}, newFormRequest(target+"?x=:", "x=a"))))

			config := &Config{}
			*tc.limit(config) = 64

			others := &Config{}

			for _, other := range testCases {
				*other.limit(others) = 64
			}

			*tc.limit(others) = 0

			assert.NotEqual(t, hintRequestTooLong, requestLimitHint(call(config, newFormRequest(target, body(64)))))
			assert.NotEqual(t, hintRequestTooLong, requestLimitHint(call(others, newFormRequest(target, body(tc.length)))))

			err := call(others, newFormRequest(target, body(tc.length+1)))

			assert.Equal(t, hintRequestTooLong, requestLimitHint(err))
			assert.Equal(t, debugRequestTooLong(tc.length, tc.length+1), ErrorToRFC6749Error(err).DebugField)

			parsed := newFormRequest(target, body(66))
			require.NoError(t, parsed.ParseForm())

			refusals := []struct {
				name     string
				have     *http.Request
				expected int
			}{
				{name: "ShouldRefuseBody", have: newFormRequest(target, body(65)), expected: 65},
				{name: "ShouldRefuseQuery", have: newFormRequest(target+"?"+body(65), ""), expected: 65},
				{name: "ShouldRefuseQueryAndBody", have: newFormRequest(target+"?"+body(32), body(33)), expected: 65},
				{name: "ShouldRefuseParsedBefore", have: parsed, expected: 66},
			}

			for _, refusal := range refusals {
				t.Run(refusal.name, func(t *testing.T) {
					err := call(config, refusal.have)

					require.Error(t, err)
					assert.Equal(t, ErrInvalidRequest.ErrorField, ErrorToRFC6749Error(err).ErrorField)
					assert.Equal(t, hintRequestTooLong, requestLimitHint(err))
					assert.Equal(t, tc.expected, ErrorToRFC6749Error(err).CodeField)
					assert.Equal(t, debugRequestTooLong(64, refusal.expected), ErrorToRFC6749Error(err).DebugField)
				})
			}
		})
	}
}

func TestRequestMaxLengthStopsReadingTheBody(t *testing.T) {
	reader := strings.NewReader("x=" + strings.Repeat("a", 1<<20))

	r := httptest.NewRequest(http.MethodPost, "https://auth.example.com/par", io.NopCloser(reader))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	provider := &Fosite{Store: storage.NewMemoryStore(), Config: &Config{PushedAuthorizeRequestMaxLength: 64}}

	requester, err := provider.NewPushedAuthorizeRequest(t.Context(), r)
	require.Error(t, err)

	assert.Equal(t, "The request for this endpoint is limited to 64 bytes however it had a larger size which is not known.", ErrorToRFC6749Error(err).DebugField)

	unread := reader.Len()

	assert.Greater(t, unread, 1<<20-1024)

	_, rerr := io.ReadAll(r.Body)

	var large *http.MaxBytesError

	require.ErrorAs(t, rerr, &large)
	assert.Equal(t, unread, reader.Len())

	rw := httptest.NewRecorder()

	provider.WritePushedAuthorizeError(t.Context(), rw, requester, err)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rw.Code)
	assert.Contains(t, rw.Body.String(), `"error":"invalid_request"`)
}

func TestRequestMaxLengthAuthorizeGet(t *testing.T) {
	provider := &Fosite{Store: storage.NewMemoryStore(), Config: &Config{AuthorizeRequestMaxLength: 64}}

	_, err := provider.NewAuthorizeRequest(t.Context(), httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?x="+strings.Repeat("a", 63), nil))

	require.ErrorIs(t, err, ErrInvalidRequest)
	assert.Equal(t, hintRequestTooLong, requestLimitHint(err))
}

func TestRequestObjectMaxLength(t *testing.T) {
	const hint = "OAuth 2.0 JWT-Secured Authorization Request request object must not be longer than %s bytes."

	testCases := []struct {
		name     string
		maximum  int
		have     int
		expected string
	}{
		{name: "ShouldAcceptConfigured", maximum: 64, have: 64},
		{name: "ShouldRefuseOverConfigured", maximum: 64, have: 65, expected: strings.Replace(hint, "%s", "64", 1)},
		{name: "ShouldAcceptDefault", maximum: 0, have: 65536},
		{name: "ShouldRefuseOverDefault", maximum: 0, have: 65537, expected: strings.Replace(hint, "%s", "65536", 1)},
		{name: "ShouldSelectDefaultForNegative", maximum: -1, have: 65536},
		{name: "ShouldAcceptOverDefaultWhenConfigured", maximum: 128 << 10, have: 65537},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			object := strings.Repeat("a", tc.have)

			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(rw, object)
			}))
			defer server.Close()

			store := storage.NewMemoryStore()
			store.Clients["foo"] = &DefaultJARClient{
				DefaultClient: &DefaultClient{ID: "foo", RedirectURIs: []string{"https://client.example.com/cb"}, ResponseTypes: []string{"code"}},
				RequestURIs:   []string{server.URL},
			}

			config := &Config{RequestObjectMaxLength: tc.maximum, AuthorizeRequestMaxLength: 4 << 20, DisableSpecialUseAddressGuard: true}
			provider := &Fosite{Store: store, Config: config}

			for parameter, expected := range map[string]error{"request=" + object: ErrInvalidRequestObject, "request_uri=" + server.URL: ErrInvalidRequestURI} {
				_, err := provider.NewAuthorizeRequest(t.Context(), newFormRequest("https://auth.example.com/authorize", "client_id=foo&response_type=code&"+parameter))

				require.Error(t, err)

				if tc.expected == "" {
					require.ErrorIs(t, err, ErrInvalidRequestObject)
					assert.NotContains(t, requestLimitHint(err), "must not be longer")

					continue
				}

				require.ErrorIs(t, err, expected)
				assert.Equal(t, tc.expected, requestLimitHint(err))
			}
		})
	}
}

func TestRequestFormBodyMethods(t *testing.T) {
	const body = "user_code=from-the-body"

	testCases := []struct {
		name     string
		have     string
		expected string
		unread   int
	}{
		{name: "ShouldReadTheBodyOfPost", have: http.MethodPost, expected: "from-the-body"},
		{name: "ShouldReadTheBodyOfPut", have: http.MethodPut, expected: "from-the-body"},
		{name: "ShouldReadTheBodyOfPatch", have: http.MethodPatch, expected: "from-the-body"},
		{name: "ShouldNotReadTheBodyOfGet", have: http.MethodGet, expected: "from-the-query", unread: len(body)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reader := strings.NewReader(body)

			r := httptest.NewRequest(tc.have, "https://auth.example.com/device?user_code=from-the-query", io.NopCloser(reader))
			r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

			provider := &Fosite{Store: storage.NewMemoryStore(), Config: &Config{}}

			_, err := provider.NewRFC8628UserAuthorizeRequest(t.Context(), r, &DefaultSession{})
			require.NoError(t, err)

			assert.Equal(t, tc.expected, r.Form.Get("user_code"))
			assert.Equal(t, tc.unread, reader.Len())

			r = httptest.NewRequest(tc.have, "https://auth.example.com/device", strings.NewReader("x="+strings.Repeat("a", 63)))
			r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

			provider.Config = &Config{DeviceUserAuthorizeRequestMaxLength: 64}

			_, err = provider.NewRFC8628UserAuthorizeRequest(t.Context(), r, &DefaultSession{})

			if tc.unread != 0 {
				require.NoError(t, err)

				return
			}

			assert.Equal(t, hintRequestTooLong, requestLimitHint(err))
		})
	}
}

func TestAccessTokenFromRequestMaxLength(t *testing.T) {
	const target = "https://rs.example.com/resource"

	token := func(length int) string { return strings.Repeat("a", length-len("access_token=")) }

	testCases := []struct {
		name     string
		opts     []AccessTokenFromRequestOption
		have     int
		parsed   bool
		expected bool
	}{
		{name: "ShouldAcceptDefault", have: 16384, expected: true},
		{name: "ShouldRefuseOverDefault", have: 16385},
		{name: "ShouldAcceptConfigured", opts: []AccessTokenFromRequestOption{WithAccessTokenRequestMaxLength(64)}, have: 64, expected: true},
		{name: "ShouldRefuseOverConfigured", opts: []AccessTokenFromRequestOption{WithAccessTokenRequestMaxLength(64)}, have: 65},
		{name: "ShouldAcceptOverDefaultWhenConfigured", opts: []AccessTokenFromRequestOption{WithAccessTokenRequestMaxLength(32768)}, have: 32768, expected: true},
		{name: "ShouldSelectDefaultForZero", opts: []AccessTokenFromRequestOption{WithAccessTokenRequestMaxLength(0)}, have: 16385},
		{name: "ShouldSelectDefaultForNegative", opts: []AccessTokenFromRequestOption{WithAccessTokenRequestMaxLength(-1)}, have: 16384, expected: true},
		{name: "ShouldNotLimitAFormParsedBefore", have: 32768, parsed: true, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newFormRequest(target, "access_token="+token(tc.have))

			if tc.parsed {
				require.NoError(t, r.ParseForm())
			}

			actual := AccessTokenFromRequest(r, tc.opts...)

			if tc.expected {
				assert.Equal(t, token(tc.have), actual)
			} else {
				assert.Empty(t, actual)
			}
		})
	}

	t.Run("ShouldNotReadTheBodyWithABearerHeader", func(t *testing.T) {
		reader := strings.NewReader("access_token=" + token(32768))

		r := newFormRequest(target, "")
		r.Body = io.NopCloser(reader)
		r.Header.Set(consts.HeaderAuthorization, "Bearer from-the-header")

		assert.Equal(t, "from-the-header", AccessTokenFromRequest(r))
		assert.Equal(t, 32768, reader.Len())
	})

	t.Run("ShouldLimitTheQueryParameter", func(t *testing.T) {
		opts := []AccessTokenFromRequestOption{WithAccessTokenURIQueryParameter(true), WithAccessTokenRequestMaxLength(64)}

		assert.Equal(t, token(64), AccessTokenFromRequest(httptest.NewRequest(http.MethodGet, target+"?access_token="+token(64), nil), opts...))
		assert.Empty(t, AccessTokenFromRequest(httptest.NewRequest(http.MethodGet, target+"?access_token="+token(65), nil), opts...))
	})
}

func TestParseRequestFormQueryEncoding(t *testing.T) {
	const (
		permitted = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?"
		hint      = "The request query has a character which must be percent-encoded."
	)

	parse := func(query string) error {
		r := httptest.NewRequest(http.MethodGet, "https://auth.example.com/endpoint", nil)
		r.URL.RawQuery = query

		return ParseRequestForm(r, 1024, http.StatusRequestEntityTooLarge)
	}

	t.Run("ShouldRefuseEveryByteOutsideOfTheGrammar", func(t *testing.T) {
		for i := range 256 {
			c := byte(i)

			err := parse("a=" + string([]byte{c}))

			switch {
			case c == ';':
				require.Error(t, err)
				assert.NotEqual(t, hint, requestLimitHint(err))
			case strings.IndexByte(permitted, c) >= 0:
				assert.NoError(t, err, "0x%02X", c)
			default:
				require.ErrorIs(t, err, ErrInvalidRequest, "0x%02X", c)
				assert.Equal(t, hint, requestLimitHint(err), "0x%02X", c)
				assert.Equal(t, http.StatusBadRequest, ErrorToRFC6749Error(err).CodeField)
			}

			assert.NoError(t, parse(fmt.Sprintf("a=%%%02X&%%%02x=b", c, c)), "0x%02X", c)
		}
	})

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldAcceptEmpty", have: ""},
		{name: "ShouldAcceptUnencodedURI", have: "redirect_uri=https://app.example.com/cb?a=b&scope=openid+profile"},
		{name: "ShouldAcceptEncodedJSON", have: "claims=%7B%22id_token%22%3A%7B%7D%7D"},
		{name: "ShouldRefuseJSON", have: `claims={"id_token":{}}`, expected: "The byte 0x7B at offset 7 of the query must be percent-encoded."},
		{name: "ShouldRefuseName", have: "a[]=b", expected: "The byte 0x5B at offset 1 of the query must be percent-encoded."},
		{name: "ShouldRefuseNonASCII", have: "a=é", expected: "The byte 0xC3 at offset 2 of the query must be percent-encoded."},
		{name: "ShouldRefuseAfterEncoded", have: "a=%7B|", expected: "The byte 0x7C at offset 5 of the query must be percent-encoded."},
		{name: "ShouldRefusePercentAtEnd", have: "a=%", expected: "The percent sign at offset 2 of the query is not followed by two hexadecimal digits."},
		{name: "ShouldRefuseShortEscape", have: "a=%7", expected: "The percent sign at offset 2 of the query is not followed by two hexadecimal digits."},
		{name: "ShouldRefuseInvalidEscape", have: "a=%7G", expected: "The percent sign at offset 2 of the query is not followed by two hexadecimal digits."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := parse(tc.have)

			if tc.expected == "" {
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.Equal(t, hint, requestLimitHint(err))
			assert.Equal(t, tc.expected, ErrorToRFC6749Error(err).DebugField)
		})
	}

	t.Run("ShouldRefuseAQueryParsedBefore", func(t *testing.T) {
		r := newFormRequest("https://auth.example.com/endpoint?a={}", "b=c")
		require.NoError(t, r.ParseForm())

		assert.ErrorIs(t, ParseRequestForm(r, 1024, http.StatusBadRequest), ErrInvalidRequest)
	})

	t.Run("ShouldNotCheckTheBody", func(t *testing.T) {
		assert.NoError(t, ParseRequestForm(newFormRequest("https://auth.example.com/endpoint", "a={}"), 1024, http.StatusBadRequest))
	})

	t.Run("ShouldAcceptWhenDisabled", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, `https://auth.example.com/endpoint?claims={"a":["b"]}&c=é`, nil)

		require.ErrorIs(t, ParseRequestForm(r, 1024, http.StatusBadRequest, WithDisableRequestQueryEncodingValidation(false)), ErrInvalidRequest)
		require.NoError(t, ParseRequestForm(r, 1024, http.StatusBadRequest, WithDisableRequestQueryEncodingValidation(true)))
		assert.Equal(t, `{"a":["b"]}`, r.Form.Get("claims"))
		assert.Equal(t, "é", r.Form.Get("c"))
	})

	t.Run("ShouldRefuseInvalidEscapeWhenDisabled", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "https://auth.example.com/endpoint?a=%7G", nil)

		assert.ErrorIs(t, ParseRequestForm(r, 1024, http.StatusBadRequest, WithDisableRequestQueryEncodingValidation(true)), ErrInvalidRequest)
	})

	t.Run("ShouldNotReturnAnAccessToken", func(t *testing.T) {
		const target = "https://rs.example.com/resource?a={}"

		assert.Empty(t, AccessTokenFromRequest(newFormRequest(target, "access_token=b")))
		assert.Equal(t, "b", AccessTokenFromRequest(newFormRequest(target, "access_token=b"), WithAccessTokenDisableRequestQueryEncodingValidation(true)))
	})
}

func TestParseRequestFormStrictQueryEncoding(t *testing.T) {
	const (
		permitted = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789&=+-._~*"
		hint      = "The request query is not encoded in the 'application/x-www-form-urlencoded' format."
	)

	parse := func(query string, opts ...ParseRequestFormOption) error {
		r := httptest.NewRequest(http.MethodGet, "https://auth.example.com/endpoint", nil)
		r.URL.RawQuery = query

		return ParseRequestForm(r, 1024, http.StatusBadRequest, append(opts, WithEnforceStrictRequestQueryEncodingValidation(true))...)
	}

	t.Run("ShouldRefuseEveryByteOutsideOfTheFormat", func(t *testing.T) {
		for i := range 256 {
			c := byte(i)

			if err := parse("a=" + string([]byte{c})); strings.IndexByte(permitted, c) >= 0 {
				assert.NoError(t, err, "0x%02X", c)
			} else {
				require.ErrorIs(t, err, ErrInvalidRequest, "0x%02X", c)
				assert.Equal(t, hint, requestLimitHint(err), "0x%02X", c)
			}
		}
	})

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldAcceptEmpty", have: ""},
		{name: "ShouldAcceptEveryEncodedValue", have: url.Values{"a b": {string([]rune{' ', '%', '&', '+', '£', '€'}), `{"a":["b"]}`}, "redirect_uri": {"https://app.example.com/cb?a=b"}}.Encode()},
		{name: "ShouldAcceptRFC6749Example", have: "a=+%25%26%2B%C2%A3%E2%82%AC"},
		{name: "ShouldAcceptOpenIDConnectExample", have: "scope=openid%20profile%20email&redirect_uri=https%3A%2F%2Fclient.example.org%2Fcb"},
		{name: "ShouldAcceptEqualsInValue", have: "state=YQ=="},
		{name: "ShouldAcceptLowercaseEscape", have: "a=%3a"},
		{name: "ShouldRefuseUnencodedURI", have: "redirect_uri=https://app.example.com/cb", expected: "The byte 0x3A at offset 18 of the query must be percent-encoded."},
		{name: "ShouldRefuseJSON", have: "claims={}", expected: "The byte 0x7B at offset 7 of the query must be percent-encoded."},
		{name: "ShouldRefuseInvalidEscape", have: "a=%7G", expected: "The percent sign at offset 2 of the query is not followed by two hexadecimal digits."},
		{name: "ShouldRefuseValueNotUTF8", have: "a=%FF", expected: "The query has a name or a value which is not UTF-8."},
		{name: "ShouldRefuseNameNotUTF8", have: "%C3=a", expected: "The query has a name or a value which is not UTF-8."},
		{name: "ShouldRefuseUTF8SplitOverParameters", have: "a=%C3&%A9=b", expected: "The query has a name or a value which is not UTF-8."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := parse(tc.have)

			if tc.expected == "" {
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.Equal(t, hint, requestLimitHint(err))
			assert.Equal(t, tc.expected, ErrorToRFC6749Error(err).DebugField)
		})
	}

	t.Run("ShouldTakePrecedenceOverDisable", func(t *testing.T) {
		assert.ErrorIs(t, parse("a={}", WithDisableRequestQueryEncodingValidation(true)), ErrInvalidRequest)
	})

	t.Run("ShouldNotReturnAnAccessToken", func(t *testing.T) {
		const target = "https://rs.example.com/resource?a=:"

		assert.Equal(t, "b", AccessTokenFromRequest(newFormRequest(target, "access_token=b")))
		assert.Empty(t, AccessTokenFromRequest(newFormRequest(target, "access_token=b"), WithAccessTokenEnforceStrictRequestQueryEncodingValidation(true)))
	})
}

func debugRequestTooLong(maximum, size int) string {
	return fmt.Sprintf("The request for this endpoint is limited to %d bytes however it had a size of %d bytes.", maximum, size)
}

func requestLimitHint(err error) string {
	if err == nil {
		return ""
	}

	return ErrorToRFC6749Error(err).HintField
}

func newFormRequest(target, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	return r
}
