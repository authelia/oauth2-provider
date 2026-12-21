// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestClientAttestationBindsRefreshTokens(t *testing.T) {
	sessions := []struct {
		name string
		new  func() oauth2.Session
	}{
		{"DefaultSession", func() oauth2.Session { return &oauth2.DefaultSession{Subject: "peter"} }},
		{"OpenIDDefaultSession", func() oauth2.Session { return &openid.DefaultSession{Subject: "peter"} }},
		{"JWTSession", func() oauth2.Session { return &hoauth2.JWTSession{Subject: "peter"} }},
		{"RFC8693DefaultSession", func() oauth2.Session {
			session := rfc8693.NewDefaultSession()
			session.Subject = "peter"

			return session
		}},
	}

	for _, session := range sessions {
		for _, store := range newAttestationComposeStores() {
			t.Run(fmt.Sprintf("%s/%T", session.name, store.store), func(t *testing.T) {
				f := newAttestationComposeFixture(t, store.store, store.memory)

				instance := newAttestationComposeKey(t)

				response, err := f.token(url.Values{
					consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
					consts.FormParameterAuthorizationCode: {f.authorize(session.new())},
					consts.FormParameterRedirectURI:       {attestationRedirectURI},
				}, instance, session.new())
				require.NoError(t, err)

				refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
				require.NotEmpty(t, refreshToken)

				_, err = f.token(url.Values{
					consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken: {refreshToken},
				}, newAttestationComposeKey(t), session.new())

				require.Error(t, err)
				assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)

				response, err = f.token(url.Values{
					consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken: {refreshToken},
				}, instance, session.new())
				require.NoError(t, err)

				_, requester, err := f.provider.IntrospectToken(t.Context(), response.GetAccessToken(), oauth2.AccessToken, session.new())
				require.NoError(t, err)

				bound, ok := requester.GetSession().(oauth2.ClientAttestationBoundSession)
				require.True(t, ok)
				assert.Equal(t, thumbprintOfAttestationKey(t, instance), bound.GetClientAttestationJWKThumbprint())

				rotated, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
				require.NotEmpty(t, rotated)

				assertionKey := newAttestationComposeKey(t)

				f.client.TokenEndpointAuthMethod = consts.ClientAuthMethodPrivateKeyJWT
				f.client.TokenEndpointAuthSigningAlg = "ES256"
				f.client.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &assertionKey.PublicKey, KeyID: "assertion", Algorithm: "ES256", Use: "sig"}}}

				_, err = f.token(url.Values{
					consts.FormParameterGrantType:           {consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken:        {rotated},
					consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
					consts.FormParameterClientAssertion: {signAttestationComposeJWT(t, assertionKey, map[string]any{"alg": "ES256", "kid": "assertion"}, map[string]any{
						"iss": attestationClientID,
						"sub": attestationClientID,
						"aud": attestationIssuer,
						"jti": "refresh-assertion",
						"iat": attestationNow.Unix(),
						"exp": attestationNow.Add(time.Minute).Unix(),
					})},
				}, nil, session.new())

				require.Error(t, err)
				assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
				assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "not authenticated with a client attestation")

				f.client.TokenEndpointAuthMethod = consts.ClientAuthMethodClientSecretPost

				_, err = f.token(url.Values{
					consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken: {rotated},
					consts.FormParameterClientSecret: {"secret"},
				}, nil, session.new())

				require.Error(t, err)
				assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
			})
		}
	}
}

func TestClientAttestationRequiresBoundSession(t *testing.T) {
	for _, store := range newAttestationComposeStores() {
		t.Run(fmt.Sprintf("%T", store.store), func(t *testing.T) {
			f := newAttestationComposeFixture(t, store.store, store.memory)

			form := url.Values{
				consts.FormParameterClientID:     {attestationClientID},
				consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
				consts.FormParameterRedirectURI:  {attestationRedirectURI},
				consts.FormParameterScope:        {consts.ScopeOffline},
				consts.FormParameterState:        {"abcdefghijklmnop"},
			}

			requester, err := f.provider.NewAuthorizeRequest(t.Context(), httptest.NewRequest(http.MethodGet, "https://as.example.com/authorize?"+form.Encode(), nil))
			require.NoError(t, err)

			requester.GrantScope(consts.ScopeOffline)

			responder, err := f.provider.NewAuthorizeResponse(t.Context(), requester, &attestationComposeSession{Session: &oauth2.DefaultSession{Subject: "peter"}})
			require.NoError(t, err)

			code := responder.GetParameters().Get(consts.FormParameterAuthorizationCode)
			require.NotEmpty(t, code)

			_, err = f.token(url.Values{
				consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: {code},
				consts.FormParameterRedirectURI:       {attestationRedirectURI},
			}, newAttestationComposeKey(t), &attestationComposeSession{Session: &oauth2.DefaultSession{}})

			require.Error(t, err)
			assert.Equal(t, "server_error", oauth2.ErrorToRFC6749Error(err).ErrorField)
			assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "ClientAttestationBoundSession")
		})
	}
}

func TestHAIPProfileClient_AttestationProfiles(t *testing.T) {
	testCases := []struct {
		name    string
		profile oauth2.ClientAttestationProfile
		shape   oauth2.ClientAttestationProfile
		err     string
	}{
		{"ShouldAuthenticateDraft12UnderDraft12", oauth2.ClientAttestationDraft12, oauth2.ClientAttestationDraft12, ""},
		{"ShouldAuthenticateDraft07UnderDraft07", oauth2.ClientAttestationDraft07, oauth2.ClientAttestationDraft07, ""},
		{"ShouldRefuseDraft07UnderDraft12", oauth2.ClientAttestationDraft12, oauth2.ClientAttestationDraft07, "invalid_client"},
		{"ShouldRefuseDraft12UnderDraft07", oauth2.ClientAttestationDraft07, oauth2.ClientAttestationDraft12, "invalid_client"},
	}

	for _, store := range newAttestationComposeStores() {
		for _, tc := range testCases {
			t.Run(fmt.Sprintf("%T/%s", store.store, tc.name), func(t *testing.T) {
				f := newHAIPComposeFixture(t, store)
				f.config.attestation.Profile = tc.profile

				dpop := newAttestationComposeKey(t)

				response, err := f.haipToken(newAttestationComposeKey(t), tc.shape, dpop, nil)

				if tc.err != "" {
					require.Error(t, err)
					assert.Equal(t, tc.err, oauth2.ErrorToRFC6749Error(err).ErrorField)

					return
				}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())
			})
		}
	}
}

func TestHAIPProfileClient_TokenBinding(t *testing.T) {
	testCases := []struct {
		name string
		cert bool
		dpop bool
		err  string
	}{
		{name: "ShouldBindTheDPoPProof", dpop: true},
		{name: "ShouldBindTheDPoPProofWithAnIncidentalCertificate", cert: true, dpop: true},
		{name: "ShouldRefuseACertificateBinding", cert: true, err: "The request requires a DPoP-bound access token, but no DPoP proof was presented to bind it to."},
		{name: "ShouldRefuseABearerToken", err: "The request requires a DPoP-bound access token, but no DPoP proof was presented to bind it to."},
	}

	for _, store := range newAttestationComposeStores() {
		for _, tc := range testCases {
			t.Run(fmt.Sprintf("%T/%s", store.store, tc.name), func(t *testing.T) {
				f := newHAIPComposeFixture(t, store)

				var (
					dpop *ecdsa.PrivateKey
					cert *x509.Certificate
				)

				if tc.dpop {
					dpop = newAttestationComposeKey(t)
				}

				if tc.cert {
					cert = gen.MustCertificate(gen.CertificateOptions{})
				}

				response, err := f.haipToken(newAttestationComposeKey(t), oauth2.ClientAttestationDraft12, dpop, cert)

				if tc.err != "" {
					require.Error(t, err)
					assert.Equal(t, "invalid_request", oauth2.ErrorToRFC6749Error(err).ErrorField)
					assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), tc.err)

					return
				}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())
			})
		}
	}
}

type attestationComposeSession struct {
	oauth2.Session
}

type attestationComposeClock struct{}

func (attestationComposeClock) Now() time.Time {
	return attestationNow
}

func (attestationComposeClock) NowUTC() time.Time {
	return attestationNow
}

type attestationComposeConfig struct {
	*oauth2.Config

	attestation *oauth2.ClientAttestationConfig
}

func (c *attestationComposeConfig) GetClientAttestationConfig(_ context.Context) *oauth2.ClientAttestationConfig {
	return c.attestation
}

type attestationComposeAnchors struct {
	root *x509.Certificate
}

func (a *attestationComposeAnchors) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return []*x509.Certificate{a.root}, nil
}

type attestationComposeStore struct {
	store  any
	memory *storage.MemoryStore
}

func newAttestationComposeStores() []attestationComposeStore {
	memory := storage.NewMemoryStore()
	hydrating := storage.NewHydratingMemoryStore()

	return []attestationComposeStore{{store: memory, memory: memory}, {store: hydrating, memory: hydrating.MemoryStore}}
}

type attestationComposeFixture struct {
	t *testing.T

	provider    *oauth2.Fosite
	client      *oauth2.DefaultJARClient
	attesterKey *ecdsa.PrivateKey
	leaf        *x509.Certificate
	jti         int
}

func newAttestationComposeFixture(t *testing.T, store any, memory *storage.MemoryStore) *attestationComposeFixture {
	t.Helper()

	f := &attestationComposeFixture{t: t}

	rootKey := newAttestationComposeKey(t)
	root := newAttestationComposeCertificate(t, rootKey, &rootKey.PublicKey, nil, true)

	f.attesterKey = newAttestationComposeKey(t)
	f.leaf = newAttestationComposeCertificate(t, rootKey, &f.attesterKey.PublicKey, root, false)

	config := &oauth2.Config{
		Issuer:                                attestationIssuer,
		Clock:                                 attestationComposeClock{},
		GlobalSecret:                          []byte("some-cool-secret-that-is-32bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
	}

	ComposeAllEnabled(config, store, gen.MustRSAKey())

	memory.Clock = func() time.Time { return attestationNow }

	f.provider = oauth2.New(store.(oauth2.Storage), &attestationComposeConfig{
		Config:      config,
		attestation: &oauth2.ClientAttestationConfig{Anchors: &attestationComposeAnchors{root: root}},
	})

	f.client = &oauth2.DefaultJARClient{
		TokenEndpointAuthMethod: consts.ClientAuthMethodAttestJWTClientAuth,
		DefaultClient: &oauth2.DefaultClient{
			ID:            attestationClientID,
			ClientSecret:  oauth2.NewPlainTextClientSecret("secret"),
			RedirectURIs:  []string{attestationRedirectURI},
			ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
			GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken, consts.GrantTypeClientCredentials},
			Scopes:        []string{consts.ScopeOffline},
		},
	}

	memory.Clients[attestationClientID] = f.client

	return f
}

func (f *attestationComposeFixture) authorize(session oauth2.Session) string {
	f.t.Helper()

	form := url.Values{
		consts.FormParameterClientID:     {attestationClientID},
		consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:  {attestationRedirectURI},
		consts.FormParameterScope:        {consts.ScopeOffline},
		consts.FormParameterState:        {"abcdefghijklmnop"},
	}

	requester, err := f.provider.NewAuthorizeRequest(f.t.Context(), httptest.NewRequest(http.MethodGet, "https://as.example.com/authorize?"+form.Encode(), nil))
	require.NoError(f.t, err)

	requester.GrantScope(consts.ScopeOffline)

	responder, err := f.provider.NewAuthorizeResponse(f.t.Context(), requester, session)
	require.NoError(f.t, err)

	code := responder.GetParameters().Get(consts.FormParameterAuthorizationCode)
	require.NotEmpty(f.t, code)

	return code
}

func (f *attestationComposeFixture) token(form url.Values, instance *ecdsa.PrivateKey, session oauth2.Session) (oauth2.AccessResponder, error) {
	f.t.Helper()

	form.Set(consts.FormParameterClientID, attestationClientID)

	r := httptest.NewRequest(http.MethodPost, testTokenEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	if instance != nil {
		f.jti++

		r.Header.Set(consts.HeaderOAuthClientAttestation, signAttestationComposeJWT(f.t, f.attesterKey, map[string]any{
			"alg": "ES256",
			"typ": consts.JSONWebTokenTypeClientAttestation,
			"x5c": []string{base64.StdEncoding.EncodeToString(f.leaf.Raw)},
		}, map[string]any{
			"sub": attestationClientID,
			"iat": attestationNow.Unix(),
			"exp": attestationNow.Add(time.Hour).Unix(),
			"cnf": map[string]any{"jwk": publicAttestationComposeJWK(f.t, instance)},
		}))

		r.Header.Set(consts.HeaderOAuthClientAttestationPoP, signAttestationComposeJWT(f.t, instance, map[string]any{
			"alg": "ES256",
			"typ": consts.JSONWebTokenTypeClientAttestationPoP,
		}, map[string]any{
			"aud": attestationIssuer,
			"jti": fmt.Sprintf("pop-%d", f.jti),
			"iat": attestationNow.Unix(),
		}))
	}

	requester, err := f.provider.NewAccessRequest(f.t.Context(), r, session)
	if err != nil {
		return nil, err
	}

	return f.provider.NewAccessResponse(f.t.Context(), requester)
}

type haipComposeClient struct {
	*oauth2.DefaultJARClient
}

func (haipComposeClient) GetHAIPProfile() bool {
	return true
}

type haipComposeFixture struct {
	*attestationComposeFixture

	config *attestationComposeConfig
}

func newHAIPComposeFixture(t *testing.T, store attestationComposeStore) *haipComposeFixture {
	t.Helper()

	f := &haipComposeFixture{attestationComposeFixture: newAttestationComposeFixture(t, store.store, store.memory)}
	f.config = f.provider.Config.(*attestationComposeConfig)
	f.config.DPoPEnabled = true
	f.config.MTLSEnabled = true

	store.memory.Clients[attestationClientID] = haipComposeClient{DefaultJARClient: f.client}

	return f
}

func (f *haipComposeFixture) haipToken(instance *ecdsa.PrivateKey, shape oauth2.ClientAttestationProfile, dpop *ecdsa.PrivateKey, cert *x509.Certificate) (oauth2.AccessResponder, error) {
	f.t.Helper()

	f.jti++

	attestation := map[string]any{
		"sub": attestationClientID,
		"exp": attestationNow.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": publicAttestationComposeJWK(f.t, instance)},
	}

	pop := map[string]any{
		"aud": attestationIssuer,
		"jti": fmt.Sprintf("pop-%d", f.jti),
		"iat": attestationNow.Unix(),
	}

	if shape == oauth2.ClientAttestationDraft07 {
		attestation["iss"] = "https://attester.example"
		pop["iss"] = attestationClientID
	} else {
		attestation["iat"] = attestationNow.Unix()
	}

	form := url.Values{
		consts.FormParameterGrantType: {consts.GrantTypeClientCredentials},
		consts.FormParameterClientID:  {attestationClientID},
	}

	r := httptest.NewRequest(http.MethodPost, testTokenEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.Header.Set(consts.HeaderOAuthClientAttestation, signAttestationComposeJWT(f.t, f.attesterKey, map[string]any{
		"alg": "ES256",
		"typ": consts.JSONWebTokenTypeClientAttestation,
		"x5c": []string{base64.StdEncoding.EncodeToString(f.leaf.Raw)},
	}, attestation))
	r.Header.Set(consts.HeaderOAuthClientAttestationPoP, signAttestationComposeJWT(f.t, instance, map[string]any{
		"alg": "ES256",
		"typ": consts.JSONWebTokenTypeClientAttestationPoP,
	}, pop))

	if dpop != nil {
		r.Header.Set(consts.HeaderDPoP, signAttestationComposeJWT(f.t, dpop, map[string]any{
			"alg": "ES256",
			"typ": consts.JSONWebTokenTypeDPoP,
			"jwk": publicAttestationComposeJWK(f.t, dpop),
		}, map[string]any{
			"jti": thumbprintOfAttestationKey(f.t, dpop),
			"htm": http.MethodPost,
			"htu": testTokenEndpoint,
			"iat": attestationNow.Unix(),
		}))
	}

	if cert != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}

	requester, err := f.provider.NewAccessRequest(f.t.Context(), r, &oauth2.DefaultSession{})
	if err != nil {
		return nil, err
	}

	return f.provider.NewAccessResponse(f.t.Context(), requester)
}

func newAttestationComposeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func newAttestationComposeCertificate(t *testing.T, signer *ecdsa.PrivateKey, public *ecdsa.PublicKey, parent *x509.Certificate, ca bool) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(attestationNow.UnixNano()),
		Subject:               pkix.Name{CommonName: "Attester"},
		NotBefore:             attestationNow.Add(-time.Hour),
		NotAfter:              attestationNow.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}

	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
		template.Subject.CommonName = "Root"
		parent = template
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}

func publicAttestationComposeJWK(t *testing.T, key *ecdsa.PrivateKey) map[string]any {
	t.Helper()

	data, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey})
	require.NoError(t, err)

	var jwk map[string]any

	require.NoError(t, json.Unmarshal(data, &jwk))

	return jwk
}

func thumbprintOfAttestationKey(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()

	sum, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(sum)
}

func signAttestationComposeJWT(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()

	encodedHeader, err := json.Marshal(header)
	require.NoError(t, err)

	encodedClaims, err := json.Marshal(claims)
	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(encodedHeader) + "." + base64.RawURLEncoding.EncodeToString(encodedClaims)
	digest := sha256.Sum256([]byte(input))

	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)

	return input + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}
