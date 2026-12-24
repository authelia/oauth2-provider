// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
)

func TestNoBindingWorkForAGrantTypeNoHandlerOwns(t *testing.T) {
	provider, store := newBothProvider(t)

	proofKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	form := url.Values{
		consts.FormParameterGrantType:    []string{"urn:example:not-a-real-grant"},
		consts.FormParameterClientID:     []string{bothClientID},
		consts.FormParameterClientSecret: []string{"an-incorrect-secret"},
	}

	r := httptest.NewRequest(http.MethodPost, testTokenEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.Header.Set(consts.HeaderDPoP, bothDPoPProof(t, proofKey, "recursion-poc"))
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{gen.MustCertificate(gen.CertificateOptions{})}}

	_, err = provider.NewAccessRequest(t.Context(), r, &oauth2.DefaultSession{})
	require.Error(t, err)

	assert.Equal(t, http.StatusBadRequest, oauth2.ErrorToRFC6749Error(err).CodeField)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The authorization grant type is not supported by the authorization server. The client with id 'both-client' requested grant type 'urn:example:not-a-real-grant' which is invalid, unknown, not supported, or not configured to be handled.")

	assert.Empty(t, store.DPoPProofJTIs)
}

func TestBothBindingsAreRecordedWhenAClientPresentsBoth(t *testing.T) {
	provider, _ := newBothProvider(t)

	proofKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cert := gen.MustCertificate(gen.CertificateOptions{})
	other := gen.MustCertificate(gen.CertificateOptions{SerialNumber: 2})

	code := bothAuthorizeForCode(t, provider)

	response, granted, err := bothTokenRequest(t, provider, url.Values{
		consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
		consts.FormParameterAuthorizationCode: []string{code},
		consts.FormParameterRedirectURI:       []string{bothRedirectURI},
	}, cert, bothDPoPProof(t, proofKey, "initial"))
	require.NoError(t, err)

	assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())

	assertBoundToBoth(t, granted, cert)

	refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
	require.NotEmpty(t, refreshToken)

	form := func() url.Values {
		return url.Values{
			consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
			consts.FormParameterRefreshToken: []string{refreshToken},
		}
	}

	t.Run("ShouldRejectARefreshMissingTheCertificate", func(t *testing.T) {
		_, _, err := bothTokenRequest(t, provider, form(), nil, bothDPoPProof(t, proofKey, "no-cert"))

		require.Error(t, err)
		assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The request requires a mutual-TLS client certificate but none was presented.")
	})

	t.Run("ShouldRejectARefreshMissingTheProof", func(t *testing.T) {
		_, _, err := bothTokenRequest(t, provider, form(), cert, "")

		require.Error(t, err)
		assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The request requires a DPoP proof but none was provided.")
	})

	t.Run("ShouldRebindARefreshWithAnotherCertificate", func(t *testing.T) {
		renewed, _, err := bothTokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
			consts.FormParameterAuthorizationCode: []string{bothAuthorizeForCode(t, provider)},
			consts.FormParameterRedirectURI:       []string{bothRedirectURI},
		}, cert, bothDPoPProof(t, proofKey, "rebind-cert-initial"))
		require.NoError(t, err)

		renewedRefreshToken, _ := renewed.ToMap()[consts.AccessResponseRefreshToken].(string)

		_, renewedRequest, err := bothTokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
			consts.FormParameterRefreshToken: []string{renewedRefreshToken},
		}, other, bothDPoPProof(t, proofKey, "rebind-cert"))
		require.NoError(t, err)

		assertBoundToBoth(t, renewedRequest, other)
	})

	t.Run("ShouldRebindARefreshWithAnotherProofKey", func(t *testing.T) {
		renewed, _, err := bothTokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
			consts.FormParameterAuthorizationCode: []string{bothAuthorizeForCode(t, provider)},
			consts.FormParameterRedirectURI:       []string{bothRedirectURI},
		}, cert, bothDPoPProof(t, proofKey, "rebind-initial"))
		require.NoError(t, err)

		rotated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		renewedRefreshToken, _ := renewed.ToMap()[consts.AccessResponseRefreshToken].(string)

		renewed, renewedRequest, err := bothTokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
			consts.FormParameterRefreshToken: []string{renewedRefreshToken},
		}, cert, bothDPoPProof(t, rotated, "rebind-key"))
		require.NoError(t, err)

		assert.Equal(t, oauth2.DPoPAccessToken, renewed.GetTokenType())

		assertBoundToBoth(t, renewedRequest, cert)

		jkt, err := (&jose.JSONWebKey{Key: rotated.Public()}).Thumbprint(crypto.SHA256)
		require.NoError(t, err)

		assert.Equal(t, base64.RawURLEncoding.EncodeToString(jkt), renewedRequest.(oauth2.DPoPBoundSession).GetDPoPJWKThumbprint())
	})

	t.Run("ShouldAcceptARefreshSatisfyingBothAndStayBoundToBoth", func(t *testing.T) {
		renewed, renewedRequest, err := bothTokenRequest(t, provider, form(), cert, bothDPoPProof(t, proofKey, "both"))
		require.NoError(t, err)

		assert.Equal(t, oauth2.DPoPAccessToken, renewed.GetTokenType())

		assertBoundToBoth(t, renewedRequest, cert)
	})
}

func TestBindingIsIndependentOfFactoryOrder(t *testing.T) {
	provider, _ := newBothProviderBindingFirst(t)

	proofKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cert := gen.MustCertificate(gen.CertificateOptions{})

	code := bothAuthorizeForCode(t, provider)

	response, granted, err := bothTokenRequest(t, provider, url.Values{
		consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
		consts.FormParameterAuthorizationCode: []string{code},
		consts.FormParameterRedirectURI:       []string{bothRedirectURI},
	}, cert, bothDPoPProof(t, proofKey, "order-initial"))
	require.NoError(t, err)

	assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())

	refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
	require.NotEmpty(t, refreshToken)

	form := url.Values{
		consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: []string{refreshToken},
	}

	t.Run("ShouldBindThePresentedDPoPKeyEvenThoughTheClientRequiresNoProof", func(t *testing.T) {
		dpop, ok := granted.(oauth2.DPoPBoundSession)
		require.True(t, ok)

		assert.NotEmpty(t, dpop.GetDPoPJWKThumbprint())
	})

	t.Run("ShouldNotBindAnIncidentalClientCertificate", func(t *testing.T) {
		mtls, ok := granted.(oauth2.MTLSBoundSession)
		require.True(t, ok)

		assert.Empty(t, mtls.GetClientCertificateSHA256Thumbprint())
	})

	t.Run("ShouldRejectARefreshThatOmitsTheProofTheGrantWasBoundTo", func(t *testing.T) {
		_, _, err := bothTokenRequest(t, provider, form, cert, "")

		require.Error(t, err)
		assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The request requires a DPoP proof but none was provided.")
	})

	t.Run("ShouldAcceptARefreshThatOmitsTheIncidentalCertificate", func(t *testing.T) {
		_, _, err := bothTokenRequest(t, provider, form, nil, bothDPoPProof(t, proofKey, "order-no-cert"))

		require.NoError(t, err)
	})
}

func newBothProviderBindingFirst(t *testing.T) (oauth2.Provider, *storage.MemoryStore) {
	t.Helper()

	store := storage.NewMemoryStore()
	config := &oauth2.Config{
		MTLSEnabled:  true,
		DPoPEnabled:  true,
		GlobalSecret: []byte("some-cool-secret-that-is-32bytes"),
	}

	provider := Compose(
		config,
		store,
		newTestCommonStrategy(config),
		DPoPAuthorizeFactory,
		DPoPTokenFactory,
		RFC8705Factory,

		OAuth2AuthorizeExplicitFactory,
		OAuth2RefreshTokenGrantFactory,
		OpenIDConnectExplicitFactory,
		OpenIDConnectRefreshFactory,
		OAuth2PKCEFactory,
	)

	store.Clients[bothClientID] = &oauth2.DefaultClient{
		ID:                                    bothClientID,
		ClientSecret:                          oauth2.NewPlainTextClientSecret(bothSecret),
		RedirectURIs:                          []string{bothRedirectURI},
		ResponseTypes:                         []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:                            []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:                                []string{consts.ScopeOffline},
		DPoPBoundAccessTokens:                 false,
		TLSClientCertificateBoundAccessTokens: false,
	}

	return provider, store
}

func assertBoundToBoth(t *testing.T, session oauth2.Session, cert *x509.Certificate) {
	t.Helper()

	mtls, ok := session.(oauth2.MTLSBoundSession)
	require.True(t, ok, "the granted session does not carry a certificate binding")

	dpop, ok := session.(oauth2.DPoPBoundSession)
	require.True(t, ok, "the granted session does not carry a DPoP binding")

	assert.Equal(t, oauth2.X509CertificateSHA256Thumbprint(cert), mtls.GetClientCertificateSHA256Thumbprint())
	assert.NotEmpty(t, dpop.GetDPoPJWKThumbprint())
}

func newBothProvider(t *testing.T) (oauth2.Provider, *storage.MemoryStore) {
	t.Helper()

	store := storage.NewMemoryStore()
	config := &oauth2.Config{
		MTLSEnabled:                           true,
		DPoPEnabled:                           true,
		GlobalSecret:                          []byte("some-cool-secret-that-is-32bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
	}

	provider := ComposeAllEnabled(config, store, gen.MustRSAKey())

	store.Clients[bothClientID] = &oauth2.DefaultClient{
		ID:                                    bothClientID,
		ClientSecret:                          oauth2.NewPlainTextClientSecret(bothSecret),
		RedirectURIs:                          []string{bothRedirectURI},
		ResponseTypes:                         []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:                            []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:                                []string{consts.ScopeOffline},
		TLSClientCertificateBoundAccessTokens: true,
		DPoPBoundAccessTokens:                 true,
	}

	return provider, store
}

func bothDPoPProof(t *testing.T, key *ecdsa.PrivateKey, jti string) string {
	t.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: &jose.JSONWebKey{Key: key, Algorithm: string(jose.ES256)}},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(jose.ContentType(consts.JSONWebTokenTypeDPoP)),
	)
	require.NoError(t, err)

	proof, err := josejwt.Signed(signer).Claims(map[string]any{
		consts.ClaimJWTID:      jti,
		consts.ClaimHTTPMethod: http.MethodPost,
		consts.ClaimHTTPURI:    testTokenEndpoint,
		consts.ClaimIssuedAt:   time.Now().Unix(),
	}).Serialize()
	require.NoError(t, err)

	return proof
}

func bothTokenRequest(t *testing.T, provider oauth2.Provider, form url.Values, cert *x509.Certificate, proof string) (response oauth2.AccessResponder, granted oauth2.Session, err error) {
	t.Helper()

	form.Set(consts.FormParameterClientID, bothClientID)
	form.Set(consts.FormParameterClientSecret, bothSecret)

	r := testTokenHTTPRequest(form, proof, cert)

	if cert == nil {
		r.TLS = &tls.ConnectionState{}
	}

	response, requester, err := testAccessResponse(t.Context(), provider, r)
	if requester == nil {
		return nil, nil, err
	}

	return response, requester.GetSession(), err
}

func bothAuthorizeForCode(t *testing.T, provider oauth2.Provider) string {
	t.Helper()

	return testAuthorizeForCode(t, provider, bothClientID, bothRedirectURI, nil)
}
