// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/par"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	federationTestIssuer   = "https://op.example"
	federationTestEndpoint = "https://op.example/authorize"
	federationTestEntity   = "https://rp.example/entity"
	federationTestOrdinary = "ordinary"
	federationTestCallback = "https://rp.example/callback"
	federationTestHostile  = "https://attacker.example/callback"
	federationTestState    = "a-state-of-some-length"
	federationTestPAR      = "urn:ietf:params:oauth:request_uri:"

	federationTestParameter = "openid_federation_request_object"
)

func TestOpenIDFederationTrustChainHint(t *testing.T) {
	signature := base64.RawURLEncoding.EncodeToString([]byte("signature"))

	object := func(header, payload string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + signature
	}

	array := func(n int) string {
		values := make([]string, n)

		for i := range values {
			values[i] = fmt.Sprintf("s%d", i)
		}

		data, err := json.Marshal(values)
		require.NoError(t, err)

		return string(data)
	}

	longest := make([]string, 13)

	for i := range longest {
		longest[i] = fmt.Sprintf("s%d", i)
	}

	// The largest part: each of the two Trust Chains with 13 statements of 65536 bytes, and as much for the rest.
	const limit = (2*13 + 1) * (64 << 10)

	large := func(n, size int) (values []string) {
		for i := range n {
			values = append(values, strings.Repeat(string(rune('a'+i)), size))
		}

		return values
	}

	statements := func(n, size int) string {
		data, err := json.Marshal(large(n, size))
		require.NoError(t, err)

		return string(data)
	}

	// A 'peer_trust_chain' which is not usable is one which no resolver accepts.
	refused := []string{""}

	automatic := []string{OpenIDFederationRegistrationTypeAutomatic}

	testCases := []struct {
		name  string
		form  url.Values
		types []string
		chain []string
		peer  []string
	}{
		{name: "ShouldReadBothHeaders", form: url.Values{"request": {object(`{"alg":"ES256","trust_chain":["a","b"],"peer_trust_chain":["c","d"]}`, `{}`)}}, chain: []string{"a", "b"}, peer: []string{"c", "d"}},
		{name: "ShouldReadThePeerHeaderAlone", form: url.Values{"request": {object(`{"peer_trust_chain":["c"]}`, `{}`)}}, peer: []string{"c"}},
		{name: "ShouldReadTheClaim", form: url.Values{"request": {object(`{"alg":"ES256"}`, `{"trust_chain":["a","b"]}`)}}, chain: []string{"a", "b"}},
		{name: "ShouldReadTheClaimWithThePeerHeader", form: url.Values{"request": {object(`{"peer_trust_chain":["c"]}`, `{"trust_chain":["a"]}`)}}, chain: []string{"a"}, peer: []string{"c"}},
		{name: "ShouldPreferTheHeader", form: url.Values{"request": {object(`{"trust_chain":["a"]}`, `{"trust_chain":["b"]}`)}}, chain: []string{"a"}},
		{name: "ShouldPreferAHeaderWhichIsNotUsable", form: url.Values{"request": {object(`{"trust_chain":"a"}`, `{"trust_chain":["b"]}`)}}},
		{name: "ShouldNotReadAPeerClaim", form: url.Values{"request": {object(`{}`, `{"peer_trust_chain":["c"]}`)}}},
		{name: "ShouldReadTheLongestChain", form: url.Values{"request": {object(`{"trust_chain":`+array(13)+`,"peer_trust_chain":`+array(13)+`}`, `{}`)}}, chain: longest, peer: longest},
		{name: "ShouldIgnoreALongerChain", form: url.Values{"request": {object(`{"trust_chain":`+array(14)+`,"peer_trust_chain":["c"]}`, `{}`)}}, peer: []string{"c"}},
		{name: "ShouldRefuseALongerPeerChain", form: url.Values{"request": {object(`{"trust_chain":["a"],"peer_trust_chain":`+array(14)+`}`, `{}`)}}, chain: []string{"a"}, peer: refused},
		{name: "ShouldRefuseAnEmptyPeerChain", form: url.Values{"request": {object(`{"trust_chain":["a"],"peer_trust_chain":[]}`, `{}`)}}, chain: []string{"a"}, peer: refused},
		{name: "ShouldRefuseAPeerChainWhichIsAString", form: url.Values{"request": {object(`{"trust_chain":["a"],"peer_trust_chain":"c"}`, `{}`)}}, chain: []string{"a"}, peer: refused},
		{name: "ShouldRefuseAPeerChainWhichIsNull", form: url.Values{"request": {object(`{"peer_trust_chain":null}`, `{}`)}}, peer: refused},
		{name: "ShouldRefuseAPeerChainWithAnEntryWhichIsNotAString", form: url.Values{"request": {object(`{"peer_trust_chain":["c",1]}`, `{}`)}}, peer: refused},
		{name: "ShouldRefuseAPeerChainWithAnEmptyEntry", form: url.Values{"request": {object(`{"trust_chain":["a"],"peer_trust_chain":["c",""]}`, `{}`)}}, chain: []string{"a"}, peer: refused},
		{name: "ShouldRefuseAPeerChainBesideAChainWhichIsNotUsable", form: url.Values{"request": {object(`{"trust_chain":"a","peer_trust_chain":"c"}`, `{}`)}}, peer: refused},
		{name: "ShouldIgnoreALongerClaim", form: url.Values{"request": {object(`{}`, `{"trust_chain":`+array(14)+`}`)}}},
		{name: "ShouldIgnoreAnEmptyChain", form: url.Values{"request": {object(`{"trust_chain":[]}`, `{}`)}}},
		{name: "ShouldIgnoreAString", form: url.Values{"request": {object(`{"trust_chain":"a"}`, `{}`)}}},
		{name: "ShouldIgnoreAnObject", form: url.Values{"request": {object(`{"trust_chain":{"0":"a"}}`, `{}`)}}},
		{name: "ShouldIgnoreNull", form: url.Values{"request": {object(`{"trust_chain":null}`, `{}`)}}},
		{name: "ShouldIgnoreAnEntryWhichIsNotAString", form: url.Values{"request": {object(`{"trust_chain":["a",1]}`, `{}`)}}},
		{name: "ShouldIgnoreANullEntry", form: url.Values{"request": {object(`{"trust_chain":["a",null]}`, `{}`)}}},
		{name: "ShouldIgnoreAnEmptyEntry", form: url.Values{"request": {object(`{"trust_chain":["a",""]}`, `{}`)}}},
		{name: "ShouldIgnoreADuplicateMember", form: url.Values{"request": {object(`{"trust_chain":["a"],"trust_chain":["b"]}`, `{}`)}}},
		{name: "ShouldIgnoreADuplicateClaim", form: url.Values{"request": {object(`{}`, `{"trust_chain":["a"],"trust_chain":["b"]}`)}}},
		{name: "ShouldIgnoreAMemberOfAnotherCase", form: url.Values{"request": {object(`{"Trust_Chain":["a"],"TRUST_CHAIN":["b"]}`, `{}`)}}},
		{name: "ShouldNotLetAMemberOfAnotherCaseReplaceTheMember", form: url.Values{"request": {object(`{"trust_chain":["a"],"Trust_Chain":["b"]}`, `{}`)}}, chain: []string{"a"}},
		{name: "ShouldIgnoreAHeaderWhichIsNull", form: url.Values{"request": {object(`null`, `{"trust_chain":["a"]}`)}}},
		{name: "ShouldIgnoreAHeaderWhichIsNotAnObject", form: url.Values{"request": {object(`["trust_chain"]`, `{"trust_chain":["a"]}`)}}},
		{name: "ShouldIgnoreAHeaderWhichIsNotJSON", form: url.Values{"request": {object(`{"trust_chain":["a"]`, `{"trust_chain":["a"]}`)}}},
		{name: "ShouldIgnoreAHeaderWhichIsNotBase64", form: url.Values{"request": {"!." + signature + "." + signature}}},
		{name: "ShouldIgnoreAnObjectWithoutDots", form: url.Values{"request": {"not a request object"}}},
		{name: "ShouldIgnoreAnObjectOfTwoParts", form: url.Values{"request": {strings.TrimSuffix(object(`{"trust_chain":["a"]}`, `{}`), "."+signature)}}},
		{name: "ShouldIgnoreAnEncryptedObject", form: url.Values{"request": {object(`{"trust_chain":["a"]}`, `{}`) + ".a.b"}}},
		{name: "ShouldIgnoreAnObjectOfOnlyDots", form: url.Values{"request": {strings.Repeat(".", 1<<20)}}},
		{name: "ShouldIgnoreAnEmptyObject", form: url.Values{"request": {""}}},
		{name: "ShouldReadStatementsOfTheLargestSize", form: url.Values{"request": {object(`{"trust_chain":`+statements(13, 64<<10)+`,"peer_trust_chain":`+statements(13, 64<<10)+`}`, `{}`)}}, chain: large(13, 64<<10), peer: large(13, 64<<10)},
		{name: "ShouldReadAClaimWithStatementsOfTheLargestSize", form: url.Values{"request": {object(`{"peer_trust_chain":`+statements(13, 64<<10)+`}`, `{"trust_chain":`+statements(13, 64<<10)+`}`)}}, chain: large(13, 64<<10), peer: large(13, 64<<10)},
		{name: "ShouldReadAHeaderOfTheLargestSize", form: url.Values{"request": {object(`{"trust_chain":["`+strings.Repeat("a", limit-20)+`"]}`, `{}`)}}, chain: []string{strings.Repeat("a", limit-20)}},
		{name: "ShouldIgnoreALargerHeader", form: url.Values{"request": {object(`{"trust_chain":["`+strings.Repeat("a", limit-19)+`"]}`, `{}`)}}},
		{name: "ShouldIgnoreALargerPayload", form: url.Values{"request": {object(`{}`, `{"trust_chain":["a"],"x":"`+strings.Repeat("a", limit)+`"}`)}}},
		{name: "ShouldReadTheHeaderWithALargerPayload", form: url.Values{"request": {object(`{"trust_chain":["a"]}`, `{"x":"`+strings.Repeat("a", limit)+`"}`)}}, chain: []string{"a"}},
		{name: "ShouldIgnoreALargerObject", form: url.Values{"request": {object(`{"trust_chain":["a"]}`, `{"x":"`+strings.Repeat("a", 4*limit)+`"}`)}}},
		{name: "ShouldNotReadARequestURI", form: url.Values{"request_uri": {object(`{"trust_chain":["a"]}`, `{}`)}}},
		{name: "ShouldNotReadARequestWithARequestURI", form: url.Values{"request": {object(`{"trust_chain":["a"]}`, `{}`)}, "request_uri": {"https://rp.example/object"}}},
		{name: "ShouldNotReadAParameter", form: url.Values{"trust_chain": {`["a"]`}}},
		{name: "ShouldNotReadWithoutAutomaticRegistration", types: []string{OpenIDFederationRegistrationTypeExplicit}, form: url.Values{"request": {object(`{"trust_chain":["a"]}`, `{}`)}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var chain, peer []string

			resolver := &federationTestResolver{resolve: func(ctx context.Context, _ string) (client Client, err error) {
				chain, peer = OpenIDFederationTrustChainFromContext(ctx)

				return nil, ErrInvalidTrustChain
			}}

			config := &Config{Issuer: federationTestIssuer, OpenIDFederationClientResolver: resolver, OpenIDFederationClientRegistrationTypes: automatic}

			config.AuthorizeRequestMaxLength, config.PushedAuthorizeRequestMaxLength = 16<<20, 16<<20

			if tc.types != nil {
				config.OpenIDFederationClientRegistrationTypes = tc.types
			}

			provider := &Fosite{Store: storage.NewMemoryStore(), Config: config}

			form := url.Values{consts.FormParameterClientID: {federationTestEntity}}

			maps.Copy(form, tc.form)

			_, err := provider.NewAuthorizeRequest(t.Context(), federationTestRequest(http.MethodPost, form))

			require.ErrorIs(t, err, ErrInvalidClient)
			assert.Equal(t, int64(1), resolver.calls.Load())
			assert.Equal(t, tc.chain, chain)
			assert.Equal(t, tc.peer, peer)

			chain, peer = nil, nil

			if tc.form.Get(consts.FormParameterRequestURI) != "" {
				return
			}

			form.Set(consts.FormParameterClientSecret, "a secret")

			_, err = provider.NewPushedAuthorizeRequest(t.Context(), federationTestRequest(http.MethodPost, form))

			require.Error(t, err)
			assert.Equal(t, int64(2), resolver.calls.Load())
			assert.Equal(t, tc.chain, chain)
			assert.Equal(t, tc.peer, peer)
		})
	}
}

func TestAutomaticRegistrationRequestObject(t *testing.T) {
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	now := time.Now()

	testCases := []struct {
		name   string
		claims map[string]any
		header map[string]any
		key    any
		alg    jose.SignatureAlgorithm
		raw    string
		outer  url.Values
		mutate func(client *federationTestClient)
		err    *RFC6749Error
		debug  string
		form   map[string]string
	}{
		{name: "ShouldAcceptTheObject", form: map[string]string{"state": federationTestState, "scope": "openid", "redirect_uri": federationTestCallback}},
		{name: "ShouldAcceptTheAudienceAsAnArrayOfOne", claims: map[string]any{"aud": []string{federationTestIssuer}}},
		{name: "ShouldAcceptAnObjectWithTheClaimTrustChain", claims: map[string]any{"trust_chain": []string{"a"}}},
		{name: "ShouldAcceptTheLatestExpiration", claims: map[string]any{"exp": now.Add(24*time.Hour - time.Minute).Unix()}},
		{name: "ShouldRefuseALaterExpiration", claims: map[string]any{"exp": now.Add(24*time.Hour + time.Minute).Unix()}, err: ErrInvalidRequestObject, debug: "'exp'"},
		{name: "ShouldRefuseAnExpirationBeyondTheRangeOfATime", claims: map[string]any{"exp": json.Number("1e300")}, err: ErrInvalidRequestObject, debug: "'exp'"},
		{name: "ShouldRefuseAnObjectWithoutASignature", alg: "none", err: ErrInvalidRequestObject, debug: "'alg' value 'none'"},
		{name: "ShouldRefuseTheAudienceWithAnother", claims: map[string]any{"aud": []string{federationTestIssuer, "https://other.example"}}, err: ErrInvalidRequestObject, debug: "'aud'"},
		{name: "ShouldRefuseTheAudienceTwice", claims: map[string]any{"aud": []string{federationTestIssuer, federationTestIssuer}}, err: ErrInvalidRequestObject, debug: "'aud'"},
		{name: "ShouldRefuseTheAudienceWithANumber", claims: map[string]any{"aud": []any{federationTestIssuer, 1}}, err: ErrInvalidRequestObject, debug: "'aud'"},
		{name: "ShouldRefuseTheAuthorizationEndpointAsAudience", claims: map[string]any{"aud": federationTestEndpoint}, err: ErrInvalidRequestObject, debug: "audience"},
		{name: "ShouldRefuseTheIssuerWithASlashAsAudience", claims: map[string]any{"aud": federationTestIssuer + "/"}, err: ErrInvalidRequestObject, debug: "audience"},
		{name: "ShouldRefuseAnEmptyAudience", claims: map[string]any{"aud": []string{}}, err: ErrInvalidRequestObject, debug: "'aud'"},
		{name: "ShouldRefuseWithoutAnAudience", claims: map[string]any{"aud": nil}, err: ErrInvalidRequestObject, debug: "'aud'"},
		{name: "ShouldRefuseWithoutAnIssuer", claims: map[string]any{"iss": nil}, err: ErrInvalidRequestObject, debug: "'iss'"},
		{name: "ShouldRefuseAnotherIssuer", claims: map[string]any{"iss": "https://other.example"}, err: ErrInvalidRequestObject, debug: "'iss'"},
		{name: "ShouldRefuseASubject", claims: map[string]any{"sub": federationTestEntity}, err: ErrInvalidRequestObject, debug: "'sub'"},
		{name: "ShouldRefuseASubjectWhichIsNull", claims: map[string]any{"sub": json.RawMessage("null")}, err: ErrInvalidRequestObject, debug: "'sub'"},
		{name: "ShouldRefuseWithoutAClientID", claims: map[string]any{"client_id": nil}, err: ErrInvalidRequestObject, debug: "'client_id'"},
		{name: "ShouldRefuseAnotherClientID", claims: map[string]any{"client_id": "https://other.example"}, err: ErrInvalidRequestObject, debug: "'client_id'"},
		{name: "ShouldRefuseWithoutAnExpiration", claims: map[string]any{"exp": nil}, err: ErrInvalidRequestObject, debug: "'exp'"},
		{name: "ShouldRefuseAnExpirationOfZero", claims: map[string]any{"exp": 0}, err: ErrInvalidRequestObject, debug: "'exp'"},
		{name: "ShouldRefuseAnExpirationWhichTruncatesToZero", claims: map[string]any{"exp": json.Number("0.5")}, err: ErrInvalidRequestObject, debug: "'exp'"},
		{name: "ShouldRefuseANegativeFractionalExpiration", claims: map[string]any{"exp": json.Number("-0.5")}, err: ErrInvalidRequestObject, debug: "expired"},
		{name: "ShouldRefuseAnExpiredObject", claims: map[string]any{"exp": now.Add(-time.Second).Unix()}, err: ErrInvalidRequestObject, debug: "expired"},
		{name: "ShouldRefuseWithoutAnIdentifier", claims: map[string]any{"jti": nil}, err: ErrInvalidRequestObject, debug: "'jti'"},
		{name: "ShouldRefuseAnEmptyIdentifier", claims: map[string]any{"jti": ""}, err: ErrInvalidRequestObject, debug: "'jti'"},
		{name: "ShouldRefuseAnIdentifierWhichIsANumber", claims: map[string]any{"jti": 1}, err: ErrInvalidRequestObject, debug: "'jti'"},
		{name: "ShouldRefuseAKeyWhichIsNotOfTheClient", key: stranger, err: ErrInvalidRequestObject, debug: "invalid signature"},
		{name: "ShouldRefuseASymmetricSignature", key: []byte(strings.Repeat("s", 64)), alg: jose.HS256, header: map[string]any{"kid": nil}, mutate: func(client *federationTestClient) {
			client.ClientSecret = NewPlainTextClientSecret(strings.Repeat("s", 64))
		}, err: ErrInvalidRequestObject, debug: "'alg'"},
		{name: "ShouldRefuseAnObjectWhichIsNotOne", raw: "a.b.c", err: ErrInvalidRequestObject},
		{name: "ShouldRefuseAParameterOfTheClaimRequest", claims: map[string]any{"request": "a"}, err: ErrInvalidRequestObject},
		{
			name:  "ShouldNotUseAParameterOutsideTheObject",
			outer: url.Values{"scope": {"openid"}, "redirect_uri": {federationTestHostile}, "state": {"another-state-of-some-length"}, "prompt": {"none"}, "nonce": {"a-nonce-of-some-length"}, "response_mode": {"fragment"}, "code_challenge": {"abc"}, "dpop_jkt": {"abc"}},
			form:  map[string]string{"state": federationTestState, "redirect_uri": federationTestCallback, "prompt": "", "nonce": "", "response_mode": "", "code_challenge": "", "dpop_jkt": ""},
		},
		{name: "ShouldRefuseAnotherResponseTypeOutsideTheObject", outer: url.Values{"response_type": {"token"}}, err: ErrInvalidRequestObject, debug: "'response_type'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, endpoint := range []string{"Authorize", "AuthorizeGet", "AuthorizeWithTheScopeOutside", "Push", "RequestURI"} {
				t.Run(endpoint, func(t *testing.T) {
					env := newFederationTestEnv(t, storage.NewMemoryStore())

					if tc.mutate != nil {
						tc.mutate(env.client)
					}

					object := tc.raw

					if object == "" {
						object = env.sign(t, tc.claims, tc.header, tc.key, tc.alg)
					}

					form := url.Values{"client_id": {federationTestEntity}, "request": {object}}

					maps.Copy(form, tc.outer)

					var (
						requester AuthorizeRequester
						err       error
					)

					switch endpoint {
					case "Push":
						requester, err = env.pushAuthenticated(t, form)
					case "AuthorizeGet":
						requester, err = env.provider.NewAuthorizeRequest(t.Context(), federationTestRequest(http.MethodGet, form))
					case "AuthorizeWithTheScopeOutside":
						form.Set("scope", "openid")

						if form.Get("response_type") == "" {
							form.Set("response_type", "code")
						}

						requester, err = env.authorize(t, form)
					case "RequestURI":
						form.Del("request")
						form.Set("request_uri", env.publish(t, object))

						requester, err = env.authorize(t, form)
					default:
						requester, err = env.authorize(t, form)
					}

					if tc.err != nil {
						require.ErrorIs(t, err, tc.err)
						assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.debug)
						assert.Nil(t, requester.GetRedirectURI())
						assert.Empty(t, env.memory.ClientAssertionJTIs)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Equal(t, federationTestCallback, requester.GetRedirectURI().String())

					if endpoint != "Push" {
						assert.Empty(t, env.memory.ClientAssertionJTIs)

						_, err = env.respond(t, requester)
						require.NoError(t, ErrorToDebugRFC6749Error(err))
					}

					assert.Contains(t, env.memory.ClientAssertionJTIs, storage.JTIMarker{Issuer: federationTestEntity, JTI: "federation-request:" + federationTestJTI})

					for name, value := range tc.form {
						assert.Equal(t, value, requester.GetRequestForm().Get(name), name)
					}

					assert.Equal(t, federationTestState, requester.GetState())
				})
			}
		})
	}
}

func TestAutomaticRegistrationRequiresARequestObject(t *testing.T) {
	plain := url.Values{
		"client_id":     {federationTestEntity},
		"scope":         {"openid"},
		"response_type": {"code"},
		"redirect_uri":  {federationTestCallback},
		"state":         {federationTestState},
	}

	with := func(values url.Values) (form url.Values) {
		form = maps.Clone(plain)

		maps.Copy(form, values)

		return form
	}

	testCases := []struct {
		name string
		form url.Values
		err  *RFC6749Error
	}{
		{"ShouldRefuseWithoutARequestObject", plain, ErrInvalidRequest},
		{"ShouldRefuseWithoutARequestObjectAndAHostileRedirectURI", with(url.Values{"redirect_uri": {federationTestHostile}}), ErrInvalidRequest},
		{"ShouldRefuseAnEmptyRequestObject", with(url.Values{"request": {""}}), ErrInvalidRequest},
		{"ShouldRefuseBoth", with(url.Values{"request": {"a.b.c"}, "request_uri": {"https://rp.example/object"}}), ErrInvalidRequest},
		{"ShouldRefuseARequestURIWhichIsNotRegistered", with(url.Values{"request_uri": {"https://rp.example/other"}}), ErrInvalidRequestURI},
		{"ShouldRefuseAPushedRequestWhichDoesNotExist", with(url.Values{"request_uri": {federationTestPAR + "unknown"}}), ErrInvalidRequestURI},
		{"ShouldRefuseAPromptOfNone", with(url.Values{"prompt": {"none"}}), ErrInvalidRequest},
		{"ShouldRefuseAFormPost", with(url.Values{"response_mode": {"form_post"}}), ErrInvalidRequest},
		{"ShouldRefuseWithoutTheOpenIDScope", with(url.Values{"scope": {""}}), ErrInvalidRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				env := newFederationTestEnv(t, storage.NewMemoryStore())

				requester, err := env.provider.NewAuthorizeRequest(t.Context(), federationTestRequest(method, tc.form))

				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, requester.GetRedirectURI())

				rw := httptest.NewRecorder()

				env.provider.WriteAuthorizeError(t.Context(), rw, requester, err)

				assert.Empty(t, rw.Header().Get("Location"))
				assert.Equal(t, tc.err.CodeField, rw.Code)
				assert.Empty(t, env.memory.ClientAssertionJTIs)
			}
		})
	}
}

func TestAutomaticRegistrationEncryptedRequestObject(t *testing.T) {
	env := newFederationTestEnv(t, storage.NewMemoryStore())

	encrypt := func(content string, nested bool) string {
		options := &jose.EncrypterOptions{}

		if nested {
			options = options.WithContentType("JWT")
		}

		encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, KeyID: "enc", Key: env.decryption.Public()}, options)
		require.NoError(t, err)

		object, err := encrypter.Encrypt([]byte(content))
		require.NoError(t, err)

		compact, err := object.CompactSerialize()
		require.NoError(t, err)

		return compact
	}

	claims, err := json.Marshal(env.claims(nil))
	require.NoError(t, err)

	form := func(object string) url.Values {
		return url.Values{"client_id": {federationTestEntity}, "request": {object}}
	}

	testCases := []struct {
		name, object, debug string
	}{
		{"ShouldRefuseAnObjectWithoutASignature", encrypt(env.sign(t, nil, nil, nil, "none"), true), "'alg' value 'none'"},
		{"ShouldRefuseClaimsWithoutASignature", encrypt(string(claims), false), "malformed"},
		{"ShouldRefuseAnObjectWhichBreaksTheProfile", encrypt(env.sign(t, map[string]any{"sub": federationTestEntity}, nil, nil, ""), true), "'sub'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requester, err := env.authorize(t, form(tc.object))

			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.debug)
			assert.Nil(t, requester.GetRedirectURI())

			_, err = env.push(t, form(tc.object))

			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.debug)
			assert.Empty(t, env.memory.ClientAssertionJTIs)
		})
	}

	_, err = env.authorize(t, form(encrypt(env.sign(t, nil, nil, nil, ""), true)))
	require.NoError(t, ErrorToDebugRFC6749Error(err))
}

func TestAutomaticRegistrationRequestObjectReuse(t *testing.T) {
	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldRefuseTheObjectTwice", func(t *testing.T) {
				env := newFederationTestEnv(t, store())
				form := url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}

				_, err := env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				requester, err := env.authorize(t, form)
				require.ErrorIs(t, err, ErrInvalidRequestObject)
				assert.Equal(t, federationTestCallback, requester.GetRedirectURI().String())

				rw := httptest.NewRecorder()

				env.provider.WriteAuthorizeError(t.Context(), rw, requester, err)

				location, err := url.Parse(rw.Header().Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, "rp.example", location.Host)
				assert.Equal(t, "invalid_request_object", location.Query().Get("error"))
				assert.Equal(t, federationTestState, location.Query().Get("state"))

				_, err = env.push(t, form)
				require.ErrorIs(t, err, ErrInvalidRequestObject)
			})

			t.Run("ShouldAcceptOneOfTwoConcurrentRequests", func(t *testing.T) {
				env := newFederationTestEnv(t, store())
				form := url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}

				var (
					group    sync.WaitGroup
					accepted atomic.Int64
					refused  atomic.Int64
				)

				requesters := make([]AuthorizeRequester, 16)

				for i := range requesters {
					var err error

					requesters[i], err = env.authorize(t, form)
					require.NoError(t, ErrorToDebugRFC6749Error(err))
				}

				start := make(chan struct{})

				for i := range requesters {
					group.Go(func() {
						<-start

						var err error

						if i%2 == 0 {
							_, err = env.respond(t, requesters[i])
						} else {
							_, err = env.push(t, form)
						}

						switch {
						case err == nil:
							accepted.Add(1)
						case errors.Is(err, ErrInvalidRequestObject):
							refused.Add(1)
						}
					})
				}

				close(start)
				group.Wait()

				assert.Equal(t, int64(1), accepted.Load())
				assert.Equal(t, int64(15), refused.Load())
				assert.LessOrEqual(t, env.issuance.issued.Load(), int64(1))
			})

			t.Run("ShouldNotUseUpTheObjectOfARequestWhichFails", func(t *testing.T) {
				for _, claims := range []map[string]any{
					{"redirect_uri": federationTestHostile},
					{"redirect_uri": nil},
					{"scope": "openid other"},
					{"state": "short"},
					{"response_type": "token"},
					{"response_mode": "unknown"},
				} {
					env := newFederationTestEnv(t, store())
					form := url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, claims, nil, nil, "")}}

					requester, err := env.authorize(t, form)
					require.Error(t, err, claims)
					assert.Empty(t, env.memory.ClientAssertionJTIs)

					if _, ok := claims["redirect_uri"]; ok {
						assert.Nil(t, requester.GetRedirectURI())
					}

					_, err = env.push(t, form)
					require.Error(t, err, claims)
					assert.Empty(t, env.memory.ClientAssertionJTIs)

					_, err = env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}})
					require.NoError(t, ErrorToDebugRFC6749Error(err))
				}
			})

			t.Run("ShouldNotUseUpTheObjectOfARequestWhichAHandlerRefuses", func(t *testing.T) {
				env := newFederationTestEnv(t, store())
				handler := &federationTestHandler{err: ErrInvalidRequest}
				env.config.AuthorizeEndpointHandlers.Append(handler)

				form := url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}

				_, err := env.authorize(t, form)
				require.ErrorIs(t, err, ErrInvalidRequest)

				_, err = env.push(t, form)
				require.ErrorIs(t, err, ErrInvalidRequest)
				assert.Empty(t, env.memory.ClientAssertionJTIs)

				handler.err = nil

				_, err = env.authorize(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			})

			t.Run("ShouldNotUseUpTheObjectOfAPushWithAProofWhichFails", func(t *testing.T) {
				env := newFederationTestEnv(t, store())
				env.config.DPoPEnabled = true

				form := url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}

				r := federationTestRequest(http.MethodPost, form)
				r.Header.Add("DPoP", "a")
				r.Header.Add("DPoP", "b")

				_, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)
				require.ErrorIs(t, err, ErrInvalidDPoPProof)
				assert.Empty(t, env.memory.ClientAssertionJTIs)

				_, err = env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			})

			t.Run("ShouldNotShareTheIdentifierWithAnotherPurpose", func(t *testing.T) {
				env := newFederationTestEnv(t, store())

				require.NoError(t, env.memory.SetClientAssertionJWT(t.Context(), federationTestEntity, federationTestJTI, time.Now().Add(time.Hour)))
				require.NoError(t, env.memory.SetClientAssertionJWT(t.Context(), "https://other.example", "federation-request:"+federationTestJTI, time.Now().Add(time.Hour)))

				_, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}})
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			})
		})
	}
}

func TestAutomaticRegistrationAuthorizeResponse(t *testing.T) {
	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			testAutomaticRegistrationAuthorizeResponse(t, store)
			testAutomaticRegistrationAuthorizeResponseState(t, store)
		})
	}
}

func testAutomaticRegistrationAuthorizeResponse(t *testing.T, store func() Storage) {
	t.Run("ShouldRespondOnceAfterALogin", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		form := env.form(t, nil)

		first, err := env.authorize(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		_, err = env.authorize(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		// An integrator may send the browser back with the form of the request.
		requester, err := env.authorize(t, first.GetRequestForm())
		require.NoError(t, ErrorToDebugRFC6749Error(err))
		assert.Empty(t, env.memory.ClientAssertionJTIs)

		responder, err := env.respond(t, requester)
		require.NoError(t, ErrorToDebugRFC6749Error(err))
		assert.Equal(t, "a", responder.GetCode())

		for _, again := range []AuthorizeRequester{requester, first} {
			responder, err = env.respond(t, again)
			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Nil(t, responder)
		}

		_, err = env.authorize(t, form)
		require.ErrorIs(t, err, ErrInvalidRequestObject)

		_, err = env.push(t, form)
		require.ErrorIs(t, err, ErrInvalidRequestObject)
		assert.Equal(t, int64(1), env.issuance.issued.Load())
	})

	t.Run("ShouldAcceptTheSameHTTPRequestAgain", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		r := federationTestRequest(http.MethodPost, env.form(t, nil))

		for range 2 {
			_, err := env.provider.NewAuthorizeRequest(t.Context(), r)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
		}
	})

	t.Run("ShouldRespondToOneOfTheConcurrentRequests", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		form := env.form(t, nil)
		requesters := make([]AuthorizeRequester, 32)

		for i := range requesters {
			var err error

			requesters[i], err = env.authorize(t, form)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
		}

		var (
			group             sync.WaitGroup
			accepted, refused atomic.Int64
		)

		start := make(chan struct{})

		for _, requester := range requesters {
			group.Go(func() {
				<-start

				if _, err := env.respond(t, requester); err == nil {
					accepted.Add(1)
				} else if errors.Is(err, ErrInvalidRequestObject) {
					refused.Add(1)
				}
			})
		}

		close(start)
		group.Wait()

		assert.Equal(t, int64(1), accepted.Load())
		assert.Equal(t, int64(31), refused.Load())
		assert.Equal(t, int64(1), env.issuance.issued.Load())
	})

	t.Run("ShouldNotUseUpTheObjectBeforeTheHandlers", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		binding := &federationTestBinding{err: ErrAccessDenied}
		env.config.AuthorizeEndpointBindingHandlers.Append(binding)

		requester, err := env.authorize(t, env.form(t, nil))
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		_, err = env.respond(t, requester)
		require.ErrorIs(t, err, ErrAccessDenied)
		assert.Empty(t, env.memory.ClientAssertionJTIs)

		binding.err = nil

		_, err = env.respond(t, requester)
		require.NoError(t, ErrorToDebugRFC6749Error(err))
	})

	t.Run("ShouldUseUpTheObjectWhenAHandlerFails", func(t *testing.T) {
		for _, failure := range []error{ErrServerError, ErrLoginRequired} {
			env := newFederationTestEnv(t, store())
			env.issuance.err = failure

			form := env.form(t, nil)

			requester, err := env.authorize(t, form)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, err = env.respond(t, requester)
			require.ErrorIs(t, err, failure)

			env.issuance.err = nil

			_, err = env.respond(t, requester)
			require.ErrorIs(t, err, ErrInvalidRequestObject)

			_, err = env.authorize(t, form)
			require.ErrorIs(t, err, ErrInvalidRequestObject)
		}
	})

	t.Run("ShouldNotUseUpTheObjectWhenAccessIsDenied", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		form := env.form(t, nil)

		requester, err := env.authorize(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		rw := httptest.NewRecorder()

		env.provider.WriteAuthorizeError(t.Context(), rw, requester, ErrAccessDenied)
		assert.Contains(t, rw.Header().Get("Location"), "error=access_denied")

		_, err = env.authorize(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))
	})

	t.Run("ShouldRefuseAnObjectWhichExpiredDuringALogin", func(t *testing.T) {
		env := newFederationTestEnv(t, store())

		synctest.Test(t, func(t *testing.T) {
			form := env.form(t, nil)

			requester, err := env.authorize(t, form)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			time.Sleep(2 * time.Minute)

			_, err = env.respond(t, requester)
			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "expired")
			assert.Zero(t, env.issuance.issued.Load())

			_, err = env.authorize(t, form)
			require.ErrorIs(t, err, ErrInvalidRequestObject)
		})
	})

	// The store may forget the first record at the expiration.
	t.Run("ShouldRefuseAnObjectWhichExpiresWhileItIsRecorded", func(t *testing.T) {
		env := newFederationTestEnv(t, store())

		synctest.Test(t, func(t *testing.T) {
			slow := &federationTestSlowStore{MemoryStore: env.memory}
			env.provider.Store = slow

			form := env.form(t, nil)

			requester, err := env.authorize(t, form)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			slow.delay = time.Minute

			_, err = env.respond(t, requester)
			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Zero(t, env.issuance.issued.Load())
		})
	})
}

func testAutomaticRegistrationAuthorizeResponseState(t *testing.T, store func() Storage) {
	carried := []struct {
		name  string
		carry func(t *testing.T, env *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester
		err   *RFC6749Error
	}{
		{"ShouldUseUpTheObjectOfAWrapper", func(_ *testing.T, _ *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			return &federationTestWrapper{AuthorizeRequester: requester}
		}, nil},
		{"ShouldUseUpTheObjectOfACopy", func(_ *testing.T, _ *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			request := *requester.(*AuthorizeRequest)

			return &request
		}, nil},
		{"ShouldUseUpTheObjectOfAStoredRequest", func(t *testing.T, env *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			return federationTestRebuild(t, requester, env.client)
		}, nil},
		{"ShouldUseUpTheObjectOfAClientWhichIsNoLongerAutomatic", func(t *testing.T, env *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			return federationTestRebuild(t, requester, env.client.DefaultRegisteredClient)
		}, nil},
		{"ShouldRefuseASanitizedRequest", func(_ *testing.T, _ *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			request := *requester.(*AuthorizeRequest)
			request.Request = *request.Sanitize([]string{"jti", "exp", "request", "redirect_uri"}).(*Request)

			return &request
		}, ErrServerError},
		{"ShouldRefuseARequestWithoutAForm", func(_ *testing.T, _ *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			request := *requester.(*AuthorizeRequest)
			request.Form = nil

			return &request
		}, ErrServerError},
		{"ShouldRefuseAMalformedValue", func(_ *testing.T, _ *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			requester.GetRequestForm().Set(federationTestParameter, "a b")

			return requester
		}, ErrServerError},
		{"ShouldRefuseAValueWithoutAnIdentifier", func(_ *testing.T, _ *federationTestEnv, requester AuthorizeRequester) AuthorizeRequester {
			requester.GetRequestForm().Set(federationTestParameter, "4102444800 ")

			return requester
		}, ErrServerError},
	}

	for _, tc := range carried {
		t.Run(tc.name, func(t *testing.T) {
			env := newFederationTestEnv(t, store())

			requester, err := env.authorize(t, env.form(t, nil))
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			requester = tc.carry(t, env, requester)

			_, err = env.respond(t, requester)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Zero(t, env.issuance.issued.Load())

				return
			}

			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Len(t, env.memory.ClientAssertionJTIs, 1)

			_, err = env.respond(t, requester)
			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Equal(t, int64(1), env.issuance.issued.Load())
		})
	}

	t.Run("ShouldNotTakeTheValueOfTheBrowser", func(t *testing.T) {
		for _, value := range []string{"pushed", "proved", "4102444800 another"} {
			env := newFederationTestEnv(t, store())
			form := env.form(t, nil)
			form.Set(federationTestParameter, value)

			requester, err := env.authorize(t, form)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, err = env.respond(t, requester)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Contains(t, env.memory.ClientAssertionJTIs, storage.JTIMarker{Issuer: federationTestEntity, JTI: "federation-request:" + federationTestJTI})

			env = newFederationTestEnv(t, store())

			requester, err = env.authorize(t, env.form(t, map[string]any{federationTestParameter: value}))
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, err = env.respond(t, requester)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Contains(t, env.memory.ClientAssertionJTIs, storage.JTIMarker{Issuer: federationTestEntity, JTI: "federation-request:" + federationTestJTI})
		}
	})

	// The request was made by a client of another kind, so it was not held to the profile.
	t.Run("ShouldRefuseAClientWhichBecameAutomatic", func(t *testing.T) {
		for _, object := range []bool{false, true} {
			for _, value := range []string{"pushed", "proved", "4102444800 another"} {
				env := newFederationTestEnv(t, store())
				env.become(t, "OrdinaryWithAURL")

				form := url.Values{
					"client_id":             {federationTestEntity},
					"scope":                 {"openid"},
					"response_type":         {"code"},
					"redirect_uri":          {federationTestCallback},
					"state":                 {federationTestState},
					"jti":                   {"another"},
					"exp":                   {"4102444800"},
					federationTestParameter: {value},
				}

				if object {
					form.Set("request", env.sign(t, map[string]any{federationTestParameter: value}, nil, nil, ""))
				}

				requester, err := env.authorize(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.NotContains(t, requester.GetRequestForm(), federationTestParameter)

				_, err = env.respond(t, federationTestRebuild(t, requester, env.client))
				require.ErrorIs(t, err, ErrServerError)
				assert.Zero(t, env.issuance.issued.Load())
			}
		}
	})

	t.Run("ShouldRefuseAPushedRequestOfAClientWhichBecameAutomatic", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		env.become(t, "OrdinaryWithAURL")

		pushed, err := env.push(t, env.form(t, nil))
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		session := &DefaultSession{}
		session.SetExpiresAt(PushedAuthorizeRequestContext, time.Now().Add(time.Minute))
		pushed.SetSession(session)

		uri := federationTestPAR + "abc"

		require.NoError(t, env.memory.CreatePARSession(t.Context(), uri, pushed))

		requester, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})
		require.NoError(t, ErrorToDebugRFC6749Error(err))
		assert.NotContains(t, requester.GetRequestForm(), federationTestParameter)

		_, err = env.respond(t, federationTestRebuild(t, requester, env.client))
		require.ErrorIs(t, err, ErrServerError)
		assert.Zero(t, env.issuance.issued.Load())
	})

	t.Run("ShouldRespondToAPushedRequestWithoutASecondRecord", func(t *testing.T) {
		for _, disabled := range []bool{false, true} {
			for _, object := range []bool{false, true} {
				env := newFederationTestEnv(t, store())
				env.config.DisablePushedAuthorizationRequestClientRefetch = disabled

				form := env.form(t, nil)

				if !object {
					form = url.Values{"client_id": {federationTestEntity}, "scope": {"openid"}, "response_type": {"code"}, "redirect_uri": {federationTestCallback}, "state": {federationTestState}}
				}

				pushed, err := env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, "proved", pushed.GetRequestForm().Get(federationTestParameter))

				known := maps.Clone(env.memory.ClientAssertionJTIs)

				// Only a request which the authorization endpoint resolved is answered.
				_, err = env.respond(t, pushed)
				require.ErrorIs(t, err, ErrServerError)

				session := &DefaultSession{}
				session.SetExpiresAt(PushedAuthorizeRequestContext, time.Now().Add(time.Minute))
				pushed.SetSession(session)

				uri := federationTestPAR + "abc"

				require.NoError(t, env.memory.CreatePARSession(t.Context(), uri, pushed))

				requester, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				_, err = env.respond(t, &federationTestWrapper{AuthorizeRequester: requester})
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, int64(1), env.issuance.issued.Load())
				assert.Equal(t, known, env.memory.ClientAssertionJTIs)
			}
		}
	})

	t.Run("ShouldRefuseAnAutomaticClientWhenAutomaticRegistrationIsNotEnabled", func(t *testing.T) {
		env := newFederationTestEnv(t, store())
		env.config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeExplicit}
		env.memory.Clients[federationTestEntity] = env.client
		env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, ErrNotFound }

		_, err := env.authorize(t, env.form(t, nil))
		require.ErrorIs(t, err, ErrServerError)
		assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "not enabled")
	})
}

func federationTestRebuild(t *testing.T, requester AuthorizeRequester, client Client) (request *AuthorizeRequest) {
	t.Helper()

	requester.SetSession(nil)

	data, err := json.Marshal(requester)
	require.NoError(t, err)

	request = NewAuthorizeRequest()
	require.NoError(t, json.Unmarshal(data, request))

	request.Client = client

	return request
}

func TestAutomaticRegistrationRequestObjectStoreFailure(t *testing.T) {
	testCases := []struct {
		name       string
		valid, set error
		err        *RFC6749Error
	}{
		{"ShouldReportAFailureToCheck", errors.New("the store is gone"), nil, ErrServerError},
		{"ShouldReportATemporaryFailureToCheck", ErrTemporarilyUnavailable, nil, ErrTemporarilyUnavailable},
		{"ShouldReportAFailureToRecord", nil, errors.New("the store is gone"), ErrServerError},
		{"ShouldReportATemporaryFailureToRecord", nil, ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
		{"ShouldReportAnotherErrorToRecord", nil, ErrInvalidRequest, ErrServerError},
		{"ShouldReportAnIdentifierWhichIsKnown", ErrJTIKnown, nil, ErrInvalidRequestObject},
		{"ShouldReportAnIdentifierWhichBecameKnown", nil, ErrJTIKnown, ErrInvalidRequestObject},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			env := newFederationTestEnv(t, storage.NewMemoryStore())
			env.provider.Store = &federationTestFaultyStore{MemoryStore: env.memory, valid: tc.valid, set: tc.set}

			form := url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}

			requester, err := env.authorize(t, form)

			if tc.valid != nil {
				assert.Equal(t, tc.err.ErrorField, ErrorToRFC6749Error(err).ErrorField)
			} else {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			}

			_, err = env.respond(t, requester)
			assert.Equal(t, tc.err.ErrorField, ErrorToRFC6749Error(err).ErrorField)
			assert.Zero(t, env.issuance.issued.Load())

			_, err = env.push(t, form)
			assert.Equal(t, tc.err.ErrorField, ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

func TestAutomaticRegistrationPushedAuthorizeRequest(t *testing.T) {
	plain := func() url.Values {
		return url.Values{
			"client_id":     {federationTestEntity},
			"scope":         {"openid"},
			"response_type": {"code"},
			"redirect_uri":  {federationTestCallback},
			"state":         {federationTestState},
		}
	}

	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, object := range []bool{false, true} {
				env := newFederationTestEnv(t, store())
				form := plain()

				if object {
					form = url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}
				}

				pushed, err := env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				uri := federationTestPAR + "abc"
				session := &DefaultSession{}
				session.SetExpiresAt(PushedAuthorizeRequestContext, time.Now().Add(time.Minute))
				pushed.SetSession(session)

				require.NoError(t, env.memory.CreatePARSession(t.Context(), uri, pushed))

				requester, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, federationTestCallback, requester.GetRedirectURI().String())

				_, err = env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})
				require.ErrorIs(t, err, ErrInvalidRequestURI)
			}
		})
	}

	methods := []struct {
		method string
		proves bool
	}{
		{"private_key_jwt", true},
		{"self_signed_tls_client_auth", true},
		{"tls_client_auth", false},
		{"client_secret_basic", false},
		{"client_secret_post", false},
		{"client_secret_jwt", false},
		{"none", false},
		{"", false},
	}

	for _, tc := range methods {
		t.Run("ShouldHoldTheMethodToTheProofOfAKey/"+tc.method, func(t *testing.T) {
			env := newFederationTestEnv(t, storage.NewMemoryStore())
			env.authentication.method = tc.method

			_, err := env.pushAuthenticated(t, plain())

			if tc.proves {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			} else {
				require.ErrorIs(t, err, ErrInvalidClient)
			}

			_, err = env.pushAuthenticated(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}})

			if tc.proves {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			} else {
				require.ErrorIs(t, err, ErrInvalidClient)
				assert.Empty(t, env.memory.ClientAssertionJTIs)
			}
		})
	}

	t.Run("ShouldHoldTheClientWhichIsUsedToTheProofOfAKey", func(t *testing.T) {
		env := newFederationTestEnv(t, storage.NewMemoryStore())
		env.authentication.client = &federationTestDocumentClient{DefaultRegisteredClient: env.client.DefaultRegisteredClient}

		for _, method := range []string{"none", "client_secret_basic", "private_key_jwt", "self_signed_tls_client_auth"} {
			env.authentication.method = method

			_, err := env.push(t, plain())
			require.ErrorIs(t, err, ErrInvalidClient, method)
		}

		// The Request Object proves possession of a key of the registration which is used.
		requester, err := env.pushAuthenticated(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}})
		require.NoError(t, ErrorToDebugRFC6749Error(err))
		assert.Same(t, env.client, requester.GetClient())
	})

	t.Run("ShouldRefuseAClientWhichIsNotAuthenticated", func(t *testing.T) {
		env := newFederationTestEnv(t, storage.NewMemoryStore())
		env.config.ClientAuthenticationStrategy = nil

		_, err := env.push(t, plain())
		require.ErrorIs(t, err, ErrInvalidClient)
		assert.Empty(t, env.memory.ClientAssertionJTIs)
	})
}

func TestPushedAuthorizeRequestOfAClientWhichChanges(t *testing.T) {
	stores := federationTestStores()

	stores["SerializingStore"] = func() Storage { return &federationTestSerializingStore{MemoryStore: storage.NewMemoryStore()} }

	for name, store := range stores {
		for _, disabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/RefetchDisabled=%t", name, disabled), func(t *testing.T) {
				testPushedAuthorizeRequestOfAClientWhichChanges(t, store, disabled)
			})
		}
	}
}

func testPushedAuthorizeRequestOfAClientWhichChanges(t *testing.T, store func() Storage, disabled bool) {
	// The client of a memory store is the one which pushed the request, and it is used when it is not fetched again.
	current := func(env *federationTestEnv) bool {
		_, serializing := env.provider.Store.(*federationTestSerializingStore)

		return serializing || !disabled
	}

	form := func(t *testing.T, env *federationTestEnv, object bool, value string) (form url.Values) {
		t.Helper()

		form = url.Values{"client_id": {federationTestEntity}, "scope": {"openid"}, "response_type": {"code"}, "redirect_uri": {federationTestCallback}, "state": {federationTestState}}

		if object {
			form = env.form(t, map[string]any{federationTestParameter: value})
		}

		form.Set(federationTestParameter, value)

		// The client authentication of the environment decides on a request with a credential.
		form.Set("client_assertion_type", consts.ClientAssertionTypeJWTBearer)
		form.Set("client_assertion", "a")

		return form
	}

	for _, kind := range []string{"OrdinaryWithAURL", "ClientIDMetadataDocument", "Explicit"} {
		for _, object := range []bool{false, true} {
			t.Run(fmt.Sprintf("ShouldRefuseThePushOfAClientWhichBecameAutomatic/%s/Object=%t", kind, object), func(t *testing.T) {
				for _, value := range []string{"proved", "pushed", "4102444800 another"} {
					env := newFederationTestEnv(t, store())
					env.config.DisablePushedAuthorizationRequestClientRefetch = disabled

					env.become(t, kind)

					pushed, uri := env.pushAndStore(t, form(t, env, object, value))
					assert.NotContains(t, pushed.GetRequestForm(), federationTestParameter)

					env.replace(&federationTestClient{DefaultRegisteredClient: env.client.DefaultRegisteredClient, registration: OpenIDFederationRegistrationTypeAutomatic})

					requester, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})

					if !current(env) {
						require.NoError(t, ErrorToDebugRFC6749Error(err))
						assert.NotContains(t, requester.GetRequestForm(), federationTestParameter)

						continue
					}

					require.ErrorIs(t, err, ErrInvalidRequestURI)
					assert.Nil(t, requester.GetRedirectURI())
				}
			})

			t.Run(fmt.Sprintf("ShouldAcceptThePushOfAClientWhichStays/%s/Object=%t", kind, object), func(t *testing.T) {
				env := newFederationTestEnv(t, store())
				env.config.DisablePushedAuthorizationRequestClientRefetch = disabled

				env.become(t, kind)

				_, uri := env.pushAndStore(t, form(t, env, object, "proved"))

				env.accepts(t, uri, "")
			})
		}
	}

	t.Run("ShouldRefuseAStoredRequestWithoutTheValue", func(t *testing.T) {
		for _, value := range []string{"", "pushed", "4102444800 another"} {
			env := newFederationTestEnv(t, store())
			env.config.DisablePushedAuthorizationRequestClientRefetch = disabled

			pushed, err := env.push(t, env.form(t, nil))
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			if value == "" {
				request := *pushed.(*AuthorizeRequest)
				request.Request = *request.Sanitize([]string{"redirect_uri", "state"}).(*Request)

				pushed = &request
			} else {
				pushed.GetRequestForm().Set(federationTestParameter, value)
			}

			responder, err := env.provider.NewPushedAuthorizeResponse(t.Context(), pushed, &DefaultSession{})
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, err = env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {responder.GetRequestURI()}})
			require.ErrorIs(t, err, ErrInvalidRequestURI)
		}
	})

	for _, object := range []bool{false, true} {
		t.Run(fmt.Sprintf("ShouldAcceptThePushOfAnAutomaticClient/Object=%t", object), func(t *testing.T) {
			env := newFederationTestEnv(t, store())
			env.config.DisablePushedAuthorizationRequestClientRefetch = disabled

			_, uri := env.pushAndStore(t, form(t, env, object, "a"))

			env.accepts(t, uri, "pushed")
		})

		t.Run(fmt.Sprintf("ShouldAcceptThePushOfAClientWhichIsNoLongerAutomatic/Object=%t", object), func(t *testing.T) {
			env := newFederationTestEnv(t, store())
			env.config.DisablePushedAuthorizationRequestClientRefetch = disabled

			_, uri := env.pushAndStore(t, form(t, env, object, "a"))

			env.replace(&federationTestClient{DefaultRegisteredClient: env.client.DefaultRegisteredClient, registration: OpenIDFederationRegistrationTypeExplicit})

			if current(env) {
				env.accepts(t, uri, "")
			} else {
				env.accepts(t, uri, "pushed")
			}
		})
	}
}

// federationUnchangedResult is the outcome of a request in the notation of TestRequestObjectOfOtherClients.
type federationUnchangedResult struct {
	Error, Redirect, State, Mode, Scope, Nonce string
}

// The expected values are those of the commit before the profile was added.
func TestRequestObjectOfOtherClients(t *testing.T) {
	const signed, unsigned = "ES256", "none"

	accepted := federationUnchangedResult{Redirect: federationTestCallback, State: federationTestState, Mode: "query", Scope: "openid"}
	refused := func(name string) federationUnchangedResult { return federationUnchangedResult{Error: name} }

	outer := url.Values{"scope": {"openid"}, "response_type": {"code"}, "redirect_uri": {federationTestCallback}, "state": {federationTestState}}

	testCases := []struct {
		name      string
		claims    map[string]any
		alg       jose.SignatureAlgorithm
		outer     url.Values
		without   bool
		again     bool
		authorize federationUnchangedResult
		push      federationUnchangedResult
	}{
		{name: "ShouldAcceptWithoutAnObject", without: true, outer: outer, authorize: accepted, push: accepted},
		{name: "ShouldAcceptTheObject", authorize: accepted, push: accepted},
		{name: "ShouldAcceptASubject", claims: map[string]any{"sub": "a"}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptWithoutAnIdentifier", claims: map[string]any{"jti": nil}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptWithoutAnExpiration", claims: map[string]any{"exp": nil}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptALateExpiration", claims: map[string]any{"exp": 1 << 40}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptWithoutAnIssuer", claims: map[string]any{"iss": nil}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptWithoutAnAudience", claims: map[string]any{"aud": nil}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptTheAudienceWithAnother", claims: map[string]any{"aud": []string{federationTestIssuer, "a"}}, authorize: accepted, push: accepted},
		{name: "ShouldAcceptTheObjectTwice", again: true, authorize: accepted, push: accepted},
		{name: "ShouldMergeTheParametersOutside", claims: map[string]any{"scope": nil, "state": nil}, outer: outer, authorize: accepted, push: federationUnchangedResult{Redirect: federationTestCallback, Mode: "query"}},
		{name: "ShouldMergeANonceOutside", outer: url.Values{"scope": {"openid"}, "response_type": {"code"}, "nonce": {"a-nonce-of-some-length"}}, authorize: federationUnchangedResult{Redirect: federationTestCallback, State: federationTestState, Mode: "query", Scope: "openid", Nonce: "a-nonce-of-some-length"}, push: accepted},
		{name: "ShouldRefuseAnotherIssuer", claims: map[string]any{"iss": "a"}, authorize: refused("invalid_request_object"), push: refused("invalid_request_object")},
		{name: "ShouldRefuseAnotherAudience", claims: map[string]any{"aud": "a"}, authorize: refused("invalid_request_object"), push: refused("invalid_request_object")},
		{name: "ShouldRefuseAnExpiredObject", claims: map[string]any{"exp": 1}, authorize: refused("invalid_request_object"), push: refused("invalid_request_object")},
		{name: "ShouldRefuseAnObjectWithoutASignature", alg: unsigned, outer: outer, authorize: federationUnchangedResult{Error: "invalid_request_object", State: federationTestState}, push: federationUnchangedResult{Error: "invalid_request_object", State: federationTestState}},
		{name: "ShouldRefuseAHostileRedirectURI", claims: map[string]any{"redirect_uri": federationTestHostile}, authorize: federationUnchangedResult{Error: "invalid_request", State: federationTestState}, push: federationUnchangedResult{Error: "invalid_request", State: federationTestState}},
		{name: "ShouldRedirectAnInvalidScope", claims: map[string]any{"scope": "openid other"}, authorize: federationUnchangedResult{Error: "invalid_scope", Redirect: federationTestCallback, State: federationTestState}, push: federationUnchangedResult{Error: "invalid_scope", Redirect: federationTestCallback, State: federationTestState}},
	}

	for _, kind := range []string{"Ordinary", "OrdinaryWithAURL", "ClientIDMetadataDocument", "Explicit", "FederationDisabled"} {
		t.Run(kind, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					env := newFederationTestEnv(t, storage.NewMemoryStore())
					id := env.become(t, kind)

					form := maps.Clone(tc.outer)
					if form == nil {
						form = url.Values{}
					}

					form.Set("client_id", id)

					if !tc.without {
						claims := map[string]any{"iss": id, "client_id": id}

						maps.Copy(claims, tc.claims)

						alg := jose.SignatureAlgorithm(signed)
						if tc.alg != "" {
							alg = tc.alg
						}

						form.Set("request", env.sign(t, claims, map[string]any{"trust_chain": []string{"a"}}, nil, alg))
					}

					requester, err := env.authorize(t, form)
					assert.Equal(t, tc.authorize, federationUnchanged(requester, err))

					requester, err = env.push(t, form)
					assert.Equal(t, tc.push, federationUnchanged(requester, err))

					if tc.again {
						requester, err = env.authorize(t, form)
						assert.Equal(t, tc.authorize, federationUnchanged(requester, err))
					}

					assert.Empty(t, env.memory.ClientAssertionJTIs)

					if tc.authorize.Error != "" {
						return
					}

					for range 2 {
						requester, err = env.authorize(t, form)
						require.NoError(t, ErrorToDebugRFC6749Error(err))
						assert.NotContains(t, requester.GetRequestForm(), federationTestParameter)

						for range 2 {
							responder, err := env.respond(t, requester)
							require.NoError(t, ErrorToDebugRFC6749Error(err))
							assert.Equal(t, "a", responder.GetCode())
						}
					}

					assert.Empty(t, env.memory.ClientAssertionJTIs)
				})
			}
		})
	}
}

const federationTestJTI = "a-jti"

type federationTestEnv struct {
	config         *Config
	provider       *Fosite
	memory         *storage.MemoryStore
	client         *federationTestClient
	resolver       *federationTestResolver
	authentication *federationTestAuthentication
	key            *ecdsa.PrivateKey
	decryption     *rsa.PrivateKey
	issuance       *federationTestIssuance
}

var federationTestDecryptionKey = sync.OnceValue(gen.MustRSAKey)

func newFederationTestEnv(t *testing.T, store Storage) (env *federationTestEnv) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	env = &federationTestEnv{key: key, decryption: federationTestDecryptionKey()}

	switch s := store.(type) {
	case *storage.HydratingMemoryStore:
		env.memory = s.MemoryStore
	case *federationTestSerializingStore:
		env.memory = s.MemoryStore
	case *storage.MemoryStore:
		env.memory = s
	}

	env.client = &federationTestClient{registration: OpenIDFederationRegistrationTypeAutomatic, DefaultRegisteredClient: &DefaultRegisteredClient{
		DefaultClient: &DefaultClient{
			ID:            federationTestEntity,
			RedirectURIs:  []string{federationTestCallback, federationTestCallback + "/other"},
			ResponseTypes: []string{"code"},
			GrantTypes:    []string{"authorization_code"},
			Scopes:        []string{"openid"},
		},
		TokenEndpointAuthMethod: "private_key_jwt",
		JSONWebKeys:             &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "rp", Use: "sig", Algorithm: "ES256"}}},
	}}

	env.resolver = &federationTestResolver{resolve: func(context.Context, string) (client Client, err error) { return env.client, nil }}
	env.authentication = &federationTestAuthentication{client: env.client, method: "private_key_jwt"}

	env.config = &Config{
		Issuer:                                  federationTestIssuer,
		JWKSFetcherStrategy:                     NewDefaultJWKSFetcherStrategy(),
		ClientAuthenticationStrategy:            env.authentication,
		OpenIDFederationClientResolver:          env.resolver,
		OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic, OpenIDFederationRegistrationTypeExplicit},
	}

	env.config.JWTStrategy = &jwt.DefaultStrategy{Config: env.config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: env.decryption, KeyID: "enc", Use: "enc", Algorithm: "RSA-OAEP-256"},
	}})}

	env.issuance = &federationTestIssuance{}
	env.config.AuthorizeEndpointHandlers.Append(env.issuance)

	if s, ok := store.(*federationTestSerializingStore); ok {
		s.config = env.config
	}

	env.config.PushedAuthorizeEndpointHandlers.Append(&par.PushedAuthorizeHandler{Storage: store, Config: env.config})

	env.provider = &Fosite{Store: store, Config: env.config}

	return env
}

// become replaces the automatic registration with a client of another kind and returns its identifier.
func (e *federationTestEnv) become(t *testing.T, kind string) (id string) {
	t.Helper()

	var client Client = e.client

	switch kind {
	case "Ordinary":
		e.client.ID = federationTestOrdinary
		client = e.client.DefaultRegisteredClient
		e.memory.Clients[e.client.ID] = client
	case "OrdinaryWithAURL":
		client = e.client.DefaultRegisteredClient
		e.memory.Clients[e.client.ID] = client
	case "ClientIDMetadataDocument":
		client = &federationTestDocumentClient{DefaultRegisteredClient: e.client.DefaultRegisteredClient}
		e.resolver.resolve = func(context.Context, string) (Client, error) { return nil, ErrNotFound }
		e.config.ClientIDMetadataDocumentResolver = &federationTestDocumentResolver{client: client}
	case "Explicit":
		e.client.registration = OpenIDFederationRegistrationTypeExplicit
	case "FederationDisabled":
		client = e.client.DefaultRegisteredClient
		e.memory.Clients[e.client.ID] = client
		e.config.OpenIDFederationClientResolver = nil
		e.config.OpenIDFederationClientRegistrationTypes = nil
	}

	e.authentication.client = client
	e.authentication.method = "client_secret_basic"

	return client.GetID()
}

func (e *federationTestEnv) claims(overrides map[string]any) (claims map[string]any) {
	claims = map[string]any{
		"iss":           federationTestEntity,
		"aud":           federationTestIssuer,
		"client_id":     federationTestEntity,
		"jti":           federationTestJTI,
		"exp":           time.Now().Add(time.Minute).Unix(),
		"response_type": "code",
		"scope":         "openid",
		"redirect_uri":  federationTestCallback,
		"state":         federationTestState,
	}

	for name, value := range overrides {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}

	return claims
}

func (e *federationTestEnv) sign(t *testing.T, overrides, header map[string]any, key any, alg jose.SignatureAlgorithm) (object string) {
	t.Helper()

	if key == nil {
		key = e.key
	}

	if alg == "" {
		alg = jose.ES256
	}

	payload, err := json.Marshal(e.claims(overrides))
	require.NoError(t, err)

	members := map[string]any{"typ": "oauth-authz-req+jwt", "alg": alg, "kid": "rp"}

	for name, value := range header {
		if value == nil {
			delete(members, name)
		} else {
			members[name] = value
		}
	}

	if alg == "none" {
		data, err := json.Marshal(members)
		require.NoError(t, err)

		return base64.RawURLEncoding.EncodeToString(data) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
	}

	options := &jose.SignerOptions{}

	for name, value := range members {
		if name != "alg" && name != "kid" {
			options = options.WithHeader(jose.HeaderKey(name), value)
		}
	}

	if kid, ok := members["kid"].(string); ok {
		key = jose.JSONWebKey{Key: key, KeyID: kid}
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, options)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	object, err = signed.CompactSerialize()
	require.NoError(t, err)

	return object
}

func (e *federationTestEnv) publish(t *testing.T, object string) (uri string) {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(object)) }))
	t.Cleanup(server.Close)

	e.client.RequestURIs = []string{server.URL + "/object"}
	e.config.DisableSpecialUseAddressGuard = true
	e.config.HTTPClient = retryablehttp.NewClient()
	e.config.HTTPClient.Logger = nil
	e.config.OpenIDFederationHTTPClient = NewSpecialUseAddressGuardedHTTPClient(WithSpecialUseAddressGuardAllowLoopback(netip.MustParseAddr("127.0.0.1")))

	return server.URL + "/object"
}

func (e *federationTestEnv) authorize(t *testing.T, form url.Values) (requester AuthorizeRequester, err error) {
	t.Helper()

	return e.provider.NewAuthorizeRequest(t.Context(), federationTestRequest(http.MethodPost, form))
}

func (e *federationTestEnv) push(t *testing.T, form url.Values) (requester AuthorizeRequester, err error) {
	t.Helper()

	return e.provider.NewPushedAuthorizeRequest(t.Context(), federationTestRequest(http.MethodPost, form))
}

// pushAuthenticated sends the request with a client credential, which the client authentication of the environment
// decides on.
func (e *federationTestEnv) pushAuthenticated(t *testing.T, form url.Values) (requester AuthorizeRequester, err error) {
	t.Helper()

	form = maps.Clone(form)
	form.Set("client_assertion_type", consts.ClientAssertionTypeJWTBearer)
	form.Set("client_assertion", "a")

	return e.provider.NewPushedAuthorizeRequest(t.Context(), federationTestRequest(http.MethodPost, form))
}

func (e *federationTestEnv) respond(t *testing.T, requester AuthorizeRequester) (responder AuthorizeResponder, err error) {
	t.Helper()

	return e.provider.NewAuthorizeResponse(t.Context(), requester, &DefaultSession{})
}

// replace makes client the current registration.
func (e *federationTestEnv) replace(client Client) {
	delete(e.memory.Clients, client.GetID())

	e.config.ClientIDMetadataDocumentResolver = nil
	e.resolver.resolve = func(context.Context, string) (Client, error) { return client, nil }
}

func (e *federationTestEnv) pushAndStore(t *testing.T, form url.Values) (requester AuthorizeRequester, uri string) {
	t.Helper()

	requester, err := e.push(t, form)
	require.NoError(t, ErrorToDebugRFC6749Error(err))

	responder, err := e.provider.NewPushedAuthorizeResponse(t.Context(), requester, &DefaultSession{})
	require.NoError(t, ErrorToDebugRFC6749Error(err))

	return requester, responder.GetRequestURI()
}

func (e *federationTestEnv) accepts(t *testing.T, uri, value string) {
	t.Helper()

	requester, err := e.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})
	require.NoError(t, ErrorToDebugRFC6749Error(err))
	assert.Equal(t, value != "", requester.GetRequestForm().Has(federationTestParameter))
	assert.Equal(t, value, requester.GetRequestForm().Get(federationTestParameter))

	_, err = e.respond(t, requester)
	require.NoError(t, ErrorToDebugRFC6749Error(err))
	assert.Equal(t, int64(1), e.issuance.issued.Load())
}

func (e *federationTestEnv) form(t *testing.T, claims map[string]any) (form url.Values) {
	t.Helper()

	return url.Values{"client_id": {federationTestEntity}, "request": {e.sign(t, claims, nil, nil, "")}}
}

func federationTestRequest(method string, form url.Values) (r *http.Request) {
	if method == http.MethodGet {
		return httptest.NewRequest(method, federationTestEndpoint+"?"+form.Encode(), nil)
	}

	r = httptest.NewRequest(method, federationTestEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func federationTestStores() map[string]func() Storage {
	return map[string]func() Storage{
		"MemoryStore":          func() Storage { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() Storage { return storage.NewHydratingMemoryStore() },
	}
}

func federationUnchanged(requester AuthorizeRequester, err error) (result federationUnchangedResult) {
	if uri := requester.GetRedirectURI(); uri != nil {
		result.Redirect = uri.String()
	}

	result.State = requester.GetState()

	if err != nil {
		result.Error = ErrorToRFC6749Error(err).ErrorField

		return result
	}

	result.Mode = string(requester.GetDefaultResponseMode())
	result.Scope = requester.GetRequestForm().Get("scope")
	result.Nonce = requester.GetRequestForm().Get("nonce")

	return result
}

type federationTestClient struct {
	*DefaultRegisteredClient

	registration string
}

func (c *federationTestClient) GetOpenIDFederationRegistrationType() (registration string) {
	return c.registration
}

type federationTestDocumentClient struct {
	*DefaultRegisteredClient
}

func (c *federationTestDocumentClient) IsClientIDMetadataDocumentClient() (is bool) {
	return true
}

type federationTestDocumentResolver struct {
	client Client
}

func (r *federationTestDocumentResolver) ResolveClientIDMetadataDocumentClient(context.Context, string) (client Client, err error) {
	return r.client, nil
}

type federationTestResolver struct {
	resolve func(ctx context.Context, id string) (client Client, err error)
	calls   atomic.Int64
}

func (r *federationTestResolver) ResolveOpenIDFederationClient(ctx context.Context, id string) (client Client, err error) {
	r.calls.Add(1)

	return r.resolve(ctx, id)
}

type federationTestAuthentication struct {
	client Client
	method string
}

func (s *federationTestAuthentication) AuthenticateClient(context.Context, *http.Request, url.Values, EndpointClientAuthStrategy) (client Client, method string, err error) {
	return s.client, s.method, nil
}

func (s *federationTestAuthentication) AuthMethodsSupported(context.Context) (methods []string) {
	return nil
}

type federationTestHandler struct {
	AuthorizeEndpointHandler

	err error
}

func (h *federationTestHandler) HandleAuthorizeEndpointRequest(context.Context, AuthorizeRequester, AuthorizeResponder) (err error) {
	return nil
}

func (h *federationTestHandler) ValidateAuthorizeRequest(context.Context, AuthorizeRequester) (err error) {
	return h.err
}

type federationTestIssuance struct {
	AuthorizeEndpointHandler

	issued atomic.Int64
	err    error
}

func (h *federationTestIssuance) HandleAuthorizeEndpointRequest(_ context.Context, request AuthorizeRequester, response AuthorizeResponder) (err error) {
	if h.err != nil {
		return h.err
	}

	h.issued.Add(1)

	request.SetResponseTypeHandled("code")
	response.AddParameter("code", "a")

	return nil
}

type federationTestBinding struct {
	err error
}

func (h *federationTestBinding) BindAuthorizeRequest(context.Context, AuthorizeRequester) (err error) {
	return h.err
}

type federationTestWrapper struct {
	AuthorizeRequester
}

// federationTestSerializingStore stores a pushed request as JSON and looks its client up when it is loaded.
type federationTestSerializingStore struct {
	*storage.MemoryStore

	config  *Config
	pushed  map[string][]byte
	clients map[string]string
	expires map[string]time.Time
}

func (s *federationTestSerializingStore) CreatePARSession(_ context.Context, requestURI string, request AuthorizeRequester) (err error) {
	stored := *request.(*AuthorizeRequest)
	stored.Session = nil

	data, err := json.Marshal(&stored)
	if err != nil {
		return err
	}

	if s.pushed == nil {
		s.pushed, s.clients, s.expires = map[string][]byte{}, map[string]string{}, map[string]time.Time{}
	}

	s.pushed[requestURI] = data
	s.clients[requestURI] = request.GetClient().GetID()
	s.expires[requestURI] = request.GetSession().GetExpiresAt(PushedAuthorizeRequestContext)

	return nil
}

func (s *federationTestSerializingStore) GetPARSession(ctx context.Context, requestURI string) (requester AuthorizeRequester, err error) {
	data, ok := s.pushed[requestURI]
	if !ok {
		return nil, ErrNotFound
	}

	request := NewAuthorizeRequest()

	if err = json.Unmarshal(data, request); err != nil {
		return nil, err
	}

	if request.Client, err = GetClient(ctx, s.config, s, s.clients[requestURI]); err != nil {
		return nil, err
	}

	request.Session = &DefaultSession{}
	request.Session.SetExpiresAt(PushedAuthorizeRequestContext, s.expires[requestURI])

	return request, nil
}

func (s *federationTestSerializingStore) DeletePARSession(_ context.Context, requestURI string) (err error) {
	if _, ok := s.pushed[requestURI]; !ok {
		return ErrNotFound
	}

	delete(s.pushed, requestURI)

	return nil
}

type federationTestSlowStore struct {
	*storage.MemoryStore

	delay time.Duration
}

func (s *federationTestSlowStore) SetClientAssertionJWT(ctx context.Context, clientID, jti string, exp time.Time) (err error) {
	time.Sleep(s.delay)

	return s.MemoryStore.SetClientAssertionJWT(ctx, clientID, jti, exp)
}

type federationTestFaultyStore struct {
	*storage.MemoryStore

	valid, set error
}

func (s *federationTestFaultyStore) ClientAssertionJWTValid(context.Context, string, string) (err error) {
	return s.valid
}

func (s *federationTestFaultyStore) SetClientAssertionJWT(context.Context, string, string, time.Time) (err error) {
	return s.set
}
