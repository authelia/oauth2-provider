// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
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
	"authelia.com/provider/oauth2/handler/openid4vci"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestOpenID4VCIFactory(t *testing.T) {
	t.Run("ShouldCreateTheAuthorizeHandler", func(t *testing.T) {
		config := newOpenID4VCIConfig()

		handler, ok := OpenID4VCIFactory(config, storage.NewMemoryStore(), nil).(*openid4vci.AuthorizeHandler)

		require.True(t, ok)
		assert.Same(t, config, handler.Config)
	})

	t.Run("ShouldPanicWithoutTheCredentialIssuerConfigProvider", func(t *testing.T) {
		assert.PanicsWithValue(t, "oauth2: OpenID4VCIFactory requires a configuration implementing oauth2.CredentialIssuerConfigProvider", func() {
			OpenID4VCIFactory(openID4VCITestConfigurator{}, storage.NewMemoryStore(), nil)
		})
	})
}

func TestOpenID4VCIPreAuthorizedCodeFactory(t *testing.T) {
	t.Run("ShouldCreateTheTokenHandler", func(t *testing.T) {
		config := newOpenID4VCIConfig()
		store := storage.NewMemoryStore()

		handler, ok := OpenID4VCIPreAuthorizedCodeFactory(config, store, newTestCommonStrategy(config)).(*openid4vci.PreAuthorizedCodeHandler)

		require.True(t, ok)
		assert.Same(t, config, handler.Config)
		assert.Same(t, store, handler.Storage)
		assert.Same(t, store, handler.CoreStorage)
		assert.Same(t, store, handler.TokenRevocationStorage)
		assert.NotNil(t, handler.AccessTokenStrategy)
		assert.NotNil(t, handler.RefreshTokenStrategy)
	})

	t.Run("ShouldRegisterWithTheTokenHandlersOnly", func(t *testing.T) {
		config := newOpenID4VCIConfig()

		_ = Compose(config, storage.NewMemoryStore(), newTestCommonStrategy(config), OpenID4VCIPreAuthorizedCodeFactory)

		require.Len(t, config.TokenEndpointHandlers, 1)
		assert.IsType(t, &openid4vci.PreAuthorizedCodeHandler{}, config.TokenEndpointHandlers[0])
		assert.Empty(t, config.AuthorizeEndpointHandlers)
		assert.Empty(t, config.TokenEndpointBindingHandlers)
	})

	t.Run("ShouldPanicWithoutTheCredentialIssuerConfigProvider", func(t *testing.T) {
		assert.PanicsWithValue(t, "oauth2: OpenID4VCIPreAuthorizedCodeFactory requires a configuration implementing oauth2.CredentialIssuerConfigProvider", func() {
			OpenID4VCIPreAuthorizedCodeFactory(openID4VCITestConfigurator{}, storage.NewMemoryStore(), nil)
		})
	})

	t.Run("ShouldPanicWithoutTheCredentialOfferStorage", func(t *testing.T) {
		assert.PanicsWithValue(t, "oauth2: OpenID4VCIPreAuthorizedCodeFactory requires a storage implementing oauth2.CredentialOfferStorage", func() {
			OpenID4VCIPreAuthorizedCodeFactory(newOpenID4VCIConfig(), struct{}{}, nil)
		})
	})
}

func TestComposeOrderOpenID4VCI(t *testing.T) {
	handler, explicit := &openid4vci.AuthorizeHandler{}, &hoauth2.AuthorizeExplicitGrantHandler{}

	testCases := []struct {
		name     string
		handlers oauth2.AuthorizeEndpointHandlers
		err      string
	}{
		{"ShouldPassBeforeTheExplicitHandler", oauth2.AuthorizeEndpointHandlers{handler, explicit}, ""},
		{"ShouldPassAlone", oauth2.AuthorizeEndpointHandlers{handler}, ""},
		{"ShouldFailAfterTheExplicitHandler", oauth2.AuthorizeEndpointHandlers{explicit, handler}, "oauth2: handlers are registered in an order which does not work: the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the hoauth2.AuthorizeExplicitGrantHandler persists"},
		{"ShouldFailAfterTheImplicitHandler", oauth2.AuthorizeEndpointHandlers{&hoauth2.AuthorizeImplicitGrantTypeHandler{}, handler}, "oauth2: handlers are registered in an order which does not work: the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the hoauth2.AuthorizeImplicitGrantTypeHandler (OAuth2AuthorizeImplicitFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the hoauth2.AuthorizeImplicitGrantTypeHandler issues an access token for"},
		{"ShouldFailAfterTheHybridHandler", oauth2.AuthorizeEndpointHandlers{&openid.OpenIDConnectHybridHandler{}, handler}, "oauth2: handlers are registered in an order which does not work: the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the openid.OpenIDConnectHybridHandler (OpenIDConnectHybridFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the openid.OpenIDConnectHybridHandler persists"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateHandlerOrder(&oauth2.Config{AuthorizeEndpointHandlers: tc.handlers})

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrHandlerOrder)
			assert.EqualError(t, err, tc.err)
		})
	}

	t.Run("ShouldPanicWhenComposedInTheWrongOrder", func(t *testing.T) {
		config := newOpenID4VCIConfig()

		assert.Panics(t, func() {
			_ = Compose(config, storage.NewMemoryStore(), newTestCommonStrategy(config), OAuth2AuthorizeExplicitFactory, OpenID4VCIFactory)
		})
	})
}

func TestOpenIDCredentialTokenResponse(t *testing.T) {
	for _, sc := range grantManagementTestStores {
		t.Run(sc.name, func(t *testing.T) {
			store, memory := sc.new()

			config := newOpenID4VCIConfig()

			flow := &grantManagementFlow{
				t:        t,
				ctx:      t.Context(),
				memory:   memory,
				provider: Compose(config, store, newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2RefreshTokenGrantFactory, OAuth2TokenIntrospectionFactory),
			}

			registerOpenID4VCIClient(memory)

			requester, err := flow.provider.NewAuthorizeRequest(flow.ctx, newGrantManagementAuthorizeRequest(url.Values{
				consts.FormParameterScope:                []string{"offline_access"},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			requester.GrantScope("offline_access")
			requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())

			responder, err := flow.provider.NewAuthorizeResponse(flow.ctx, requester, &oauth2.DefaultSession{Subject: "peter"})
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			issued := flow.redeem(responder.GetCode())

			refreshed, err := flow.refresh(grantManagementRefreshToken(t, issued))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			_, introspected, err := flow.provider.IntrospectToken(flow.ctx, refreshed.GetAccessToken(), oauth2.AccessToken, &oauth2.DefaultSession{})
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			expected := []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}}}

			assert.Equal(t, expected, openID4VCIResponseDetails(t, issued))
			assert.Equal(t, expected, openID4VCIResponseDetails(t, refreshed))
			assert.Contains(t, introspected.GetGrantedAudience(), "https://as.example.com")
		})
	}
}

func TestOpenIDCredentialDownscopedRefresh(t *testing.T) {
	pid := map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}}
	mdl := map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}}
	derived := map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}, "derived_from_scope": "mdl_scope"}

	for _, sc := range grantManagementTestStores {
		t.Run(sc.name, func(t *testing.T) {
			t.Run("ShouldDropADerivedDetailAndRestoreItWithTheScope", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"}]`, "offline_access", "pid_scope", "mdl_scope"))

				narrowed, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access pid_scope", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				_, introspected, err := flow.provider.IntrospectToken(flow.ctx, narrowed.GetAccessToken(), oauth2.AccessToken, &oauth2.DefaultSession{})
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				restored, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, narrowed), "offline_access pid_scope mdl_scope", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				assert.Equal(t, []any{pid, derived}, openID4VCIResponseDetails(t, issued))
				assert.Equal(t, []any{pid}, openID4VCIResponseDetails(t, narrowed))
				assert.Equal(t, []string{"pid"}, oauth2.CredentialConfigurationIDs(introspected.GetGrantedAuthorizationDetails()))
				assert.Equal(t, []any{pid, derived}, openID4VCIResponseDetails(t, restored))
			})

			t.Run("ShouldKeepExplicitDetails", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"},{"type":"openid_credential","credential_configuration_id":"mdl"}]`, "offline_access", "pid_scope", "mdl_scope"))

				narrowed, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				assert.Equal(t, []any{pid, mdl}, openID4VCIResponseDetails(t, narrowed))
			})

			t.Run("ShouldKeepADetailRequestedExplicitlyAndByScope", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"}]`, "offline_access", "pid_scope"))

				narrowed, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				assert.Equal(t, []any{pid}, openID4VCIResponseDetails(t, issued))
				assert.Equal(t, []any{pid}, openID4VCIResponseDetails(t, narrowed))
			})

			t.Run("ShouldRefuseARequestForADroppedDetail", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"}]`, "offline_access", "pid_scope", "mdl_scope"))

				_, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access pid_scope", `[{"type":"openid_credential","credential_configuration_id":"mdl"}]`)

				assert.ErrorIs(t, err, oauth2.ErrInvalidAuthorizationDetails)
			})
		})
	}
}

func TestAuthorizationDetailsTypesSupportedOpenIDCredential(t *testing.T) {
	config := newOpenID4VCIConfig()
	config.EndpointURLs = oauth2.EndpointURLs{
		Authorization: "https://as.example.com/authorize",
		Token:         "https://as.example.com/token",
		JWKS:          "https://as.example.com/jwks.json",
	}

	provider := Compose(config, storage.NewMemoryStore(), newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2RefreshTokenGrantFactory)

	metadata, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
	require.NoError(t, err)
	require.NotNil(t, metadata.RFC9396RichAuthorizationRequestsMetadata)

	assert.Contains(t, metadata.AuthorizationDetailsTypesSupported, oauth2.AuthorizationDetailsTypeOpenIDCredential)
}

func TestCredentialFlow_KeyAttestation(t *testing.T) {
	for _, sc := range grantManagementTestStores {
		t.Run(sc.name, func(t *testing.T) {
			store, memory := sc.new()

			now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
			rootKey, root := newKeyAttestationTestCertificate(t, now, "Root", nil, nil)
			leafKey, leaf := newKeyAttestationTestCertificate(t, now, "Leaf", root, rootKey)
			datasets := &keyAttestationTestDatasets{}

			config := newOpenID4VCIConfig()
			config.Clock = keyAttestationTestClock{now: now}
			config.CredentialIssuer.BatchSize = 2
			config.CredentialIssuer.AllowBearerAccessTokens = true
			config.AccessTokenLifespan = 5 * time.Minute
			config.CredentialIssuer.Keys = &keyAttestationTestIssuerKeys{key: leafKey, chain: []*x509.Certificate{leaf}}
			config.CredentialIssuer.Datasets = datasets
			config.CredentialIssuer.KeyAttestations = &oauth2.CredentialKeyAttestationConfig{Anchors: &keyAttestationTestAnchors{anchors: []*x509.Certificate{root}}}
			config.CredentialIssuer.Configurations[0].CryptographicBindingMethodsSupported = []string{oauth2.CredentialBindingMethodJWK}
			config.CredentialIssuer.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}
			config.CredentialIssuer.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}
			config.CredentialIssuer.Strategy = NewOpenID4VCIStrategy(config)

			registerOpenID4VCIClient(memory)

			flow := &grantManagementFlow{
				t:        t,
				ctx:      t.Context(),
				memory:   memory,
				provider: Compose(config, store, newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2TokenIntrospectionFactory),
			}

			_, code := flow.authorize(url.Values{consts.FormParameterScope: []string{"pid_scope"}}, "pid_scope")

			token := flow.redeem(code).GetAccessToken()

			nonce, err := flow.provider.NewCredentialNonceResponse(flow.ctx, httptest.NewRequest(http.MethodPost, "https://as.example.com/nonce", nil))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			holders := []*ecdsa.PrivateKey{newKeyAttestationTestKey(t), newKeyAttestationTestKey(t)}

			attestation := signKeyAttestationTestJWT(t, leafKey, leaf, map[string]any{
				"iat":           now.Unix(),
				"key_storage":   []string{"iso_18045_high"},
				"attested_keys": []any{&jose.JSONWebKey{Key: &holders[0].PublicKey}, &jose.JSONWebKey{Key: &holders[1].PublicKey}},
				"nonce":         nonce.CNonce,
			})

			body, err := json.Marshal(map[string]any{
				oauth2.CredentialMemberConfigurationID: "pid",
				"proofs":                               map[string]any{oauth2.CredentialProofTypeAttestation: []string{attestation}},
			})
			require.NoError(t, err)

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/credential", bytes.NewReader(body))
			r.Header.Set(consts.HeaderContentType, consts.MediaTypeApplicationJSON)
			r.Header.Set(consts.HeaderAuthorization, "Bearer "+token)

			request, err := flow.provider.NewCredentialRequest(flow.ctx, r, &oauth2.DefaultSession{})
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			response, err := flow.provider.NewCredentialResponse(flow.ctx, request)
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			require.Len(t, response.Credentials, 2)
			require.Len(t, datasets.calls, 2)
			require.Len(t, request.GetKeyAttestations(), 2)

			for i, holder := range holders {
				assert.Equal(t, keyAttestationTestJWK(t, &holder.PublicKey), keyAttestationTestCredentialKey(t, response.Credentials[i].Credential))
				assert.True(t, holder.PublicKey.Equal(datasets.calls[i].key.Key))
				assert.Equal(t, i, datasets.calls[i].index)
				assert.Same(t, request.GetKeyAttestations()[i], datasets.calls[i].attestation)
				assert.Equal(t, []string{"iso_18045_high"}, datasets.calls[i].attestation.KeyStorage)
			}
		})
	}
}

type openID4VCITestConfigurator struct {
	oauth2.Configurator
}

func newOpenID4VCIConfig() *oauth2.Config {
	config := &oauth2.Config{
		Issuer:       "https://as.example.com",
		GlobalSecret: []byte("some-cool-secret-that-is-32bytes"),
		CredentialIssuer: &oauth2.CredentialIssuerConfig{
			Configurations: []*oauth2.CredentialConfiguration{
				{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
				{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
			},
		},
	}

	config.AuthorizationDetailsTypeHandlers = []oauth2.AuthorizationDetailsTypeHandler{
		&oauth2.OpenIDCredentialAuthorizationDetailsTypeHandler{Config: config},
	}

	return config
}

func registerOpenID4VCIClient(memory *storage.MemoryStore) {
	memory.Clients[grantManagementClientID] = &oauth2.DefaultClient{
		ID:            grantManagementClientID,
		ClientSecret:  oauth2.NewPlainTextClientSecret(grantManagementClientSecret),
		RedirectURIs:  []string{grantManagementRedirectURI},
		ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:        []string{"pid_scope", "mdl_scope", "offline_access"},
	}
}

func openID4VCIResponseDetails(t *testing.T, response oauth2.AccessResponder) any {
	t.Helper()

	data, err := json.Marshal(response.ToMap())
	require.NoError(t, err)

	var decoded map[string]any

	require.NoError(t, json.Unmarshal(data, &decoded))

	return decoded[consts.AccessResponseAuthorizationDetails]
}

func newOpenID4VCIFlow(t *testing.T, stores func() (any, *storage.MemoryStore)) *grantManagementFlow {
	t.Helper()

	store, memory := stores()

	config := newOpenID4VCIConfig()

	registerOpenID4VCIClient(memory)

	return &grantManagementFlow{
		t:        t,
		ctx:      t.Context(),
		memory:   memory,
		provider: Compose(config, store, newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2RefreshTokenGrantFactory, OAuth2TokenIntrospectionFactory),
	}
}

func (f *grantManagementFlow) openID4VCIAuthorize(details string, scopes ...string) (code string) {
	f.t.Helper()

	requester, err := f.provider.NewAuthorizeRequest(f.ctx, newGrantManagementAuthorizeRequest(url.Values{
		consts.FormParameterScope:                []string{strings.Join(scopes, " ")},
		consts.FormParameterAuthorizationDetails: []string{details},
	}))
	require.NoError(f.t, oauth2.ErrorToDebugRFC6749Error(err))

	for _, scope := range scopes {
		requester.GrantScope(scope)
	}

	requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())

	responder, err := f.provider.NewAuthorizeResponse(f.ctx, requester, &oauth2.DefaultSession{Subject: "peter"})
	require.NoError(f.t, oauth2.ErrorToDebugRFC6749Error(err))

	return responder.GetCode()
}

func (f *grantManagementFlow) openID4VCIRefresh(token, scope, details string) (oauth2.AccessResponder, error) {
	f.t.Helper()

	form := url.Values{
		consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: []string{token},
		consts.FormParameterScope:        []string{scope},
	}

	if details != "" {
		form.Set(consts.FormParameterAuthorizationDetails, details)
	}

	return f.exchange(form)
}

type keyAttestationTestClock struct {
	now time.Time
}

func (c keyAttestationTestClock) Now() time.Time { return c.now }

func (c keyAttestationTestClock) NowUTC() time.Time { return c.now.UTC() }

type keyAttestationTestAnchors struct {
	anchors []*x509.Certificate
}

func (a *keyAttestationTestAnchors) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return a.anchors, nil
}

type keyAttestationTestIssuerKeys struct {
	key   crypto.Signer
	chain []*x509.Certificate
}

func (k *keyAttestationTestIssuerKeys) GetCredentialSigningKey(_ context.Context, _ string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	return k.key, jose.ES256, k.chain, nil
}

type keyAttestationTestDatasetCall struct {
	index       int
	key         *jose.JSONWebKey
	attestation *oauth2.KeyAttestation
}

type keyAttestationTestDatasets struct {
	calls []keyAttestationTestDatasetCall
}

func (d *keyAttestationTestDatasets) GetCredentialDataset(_ context.Context, request oauth2.CredentialRequester, _ *oauth2.CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (*oauth2.CredentialDataset, error) {
	d.calls = append(d.calls, keyAttestationTestDatasetCall{index: index, key: holderKey, attestation: request.GetKeyAttestations()[index]})

	return &oauth2.CredentialDataset{Claims: map[string]any{"given_name": "Arthur"}}, nil
}

func newKeyAttestationTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func newKeyAttestationTestCertificate(t *testing.T, now time.Time, name string, parent *x509.Certificate, parentKey crypto.Signer) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	key := newKeyAttestationTestKey(t)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  parent == nil,
	}

	if parent == nil {
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, parentKey = template, key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return key, certificate
}

func signKeyAttestationTestJWT(t *testing.T, key crypto.Signer, leaf *x509.Certificate, claims map[string]any) string {
	t.Helper()

	options := (&jose.SignerOptions{}).WithType(jose.ContentType(jwt.JSONWebTokenTypeKeyAttestation)).WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(leaf.Raw)})

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, options)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	jws, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err := jws.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func keyAttestationTestJWK(t *testing.T, key any) map[string]any {
	t.Helper()

	data, err := json.Marshal(&jose.JSONWebKey{Key: key})
	require.NoError(t, err)

	var decoded map[string]any

	require.NoError(t, json.Unmarshal(data, &decoded))

	return decoded
}

func keyAttestationTestCredentialKey(t *testing.T, credential string) any {
	t.Helper()

	issuerJWT, _, _ := strings.Cut(credential, "~")
	segments := strings.Split(issuerJWT, ".")
	require.Len(t, segments, 3)

	data, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)

	var claims map[string]any

	require.NoError(t, json.Unmarshal(data, &claims))

	cnf, ok := claims["cnf"].(map[string]any)
	require.True(t, ok)

	return cnf["jwk"]
}
