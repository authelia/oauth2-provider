// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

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
	"errors"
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
	josejwt "authelia.com/provider/jose/jwt"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestCredentialEndpointScope(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

			holder := newCredentialHolderKey(t)

			rw := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			credentials := credentialResponseCredentials(t, rw)
			require.Len(t, credentials, 1)

			header := credentialHeader(t, credentials[0])
			verified := h.verify(credentials[0], holder)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "dc+sd-jwt", header["typ"])
			assert.Equal(t, testCredentialVCT, verified.Type)
			assert.Equal(t, credentialPublicJWK(t, &holder.PublicKey), credentialPublicJWK(t, verified.HolderKey.Key))
			assert.Equal(t, "Arthur", verified.Payload["given_name"])
			assert.NotNil(t, verified.Payload["iat"])
		})
	}
}

func TestCredentialEndpointAuthorizationDetails(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			token := h.issueDetails().GetAccessToken()

			holder := newCredentialHolderKey(t)

			rw := h.send(h.dpopRequest(token, h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			rejected := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
			assert.Equal(t, http.StatusBadRequest, rejected.Code)
			assert.Equal(t, "invalid_credential_request", credentialError(t, rejected))
		})
	}
}

func TestCredentialEndpointBatch(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

			holders := []*ecdsa.PrivateKey{newCredentialHolderKey(t), newCredentialHolderKey(t), newCredentialHolderKey(t)}

			proofs := make([]string, 0, len(holders)+1)

			for _, holder := range holders {
				proofs = append(proofs, h.keyProof(holder, h.nonce(), testCredentialIssuer))
			}

			rw := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": proofs},
			}), ""))

			credentials := credentialResponseCredentials(t, rw)
			require.Len(t, credentials, 3)

			indexes := make([]any, len(credentials))

			for i, credential := range credentials {
				verified := h.verify(credential, holders[i])

				indexes[i] = verified.Status["status_list"].(map[string]any)["idx"]
			}

			calls := h.datasets.calls

			rejected := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": append(proofs, h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer))},
			}), ""))

			assert.Equal(t, http.StatusOK, rw.Code)
			require.Len(t, calls, 3)

			for i, call := range calls {
				assert.Equal(t, i, call.index)
				assert.Equal(t, credentialPublicJWK(t, &holders[i].PublicKey), credentialPublicJWK(t, call.key.Key))
			}

			assert.Equal(t, []any{json.Number("0"), json.Number("1"), json.Number("2")}, credentialNumbers(indexes))
			assert.Equal(t, http.StatusBadRequest, rejected.Code)
			assert.Equal(t, "invalid_credential_request", credentialError(t, rejected))
		})
	}
}

func TestCredentialEndpointAfterRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			issued := h.issueDetails()

			refreshToken, ok := issued.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.True(t, ok)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			details := h.tokenResponseDetails(issued)

			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
			require.Len(t, details, 1)
			assert.Equal(t, []any{"pid"}, details[0].(map[string]any)[CredentialMemberIdentifiers])
			assert.Equal(t, details, h.tokenResponseDetails(refreshed))
		})
	}
}

func TestCredentialEndpointScopeAfterRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			issued := h.issue(url.Values{consts.FormParameterScope: []string{"pid " + consts.ScopeOffline}}, "pid", consts.ScopeOffline)

			refreshToken, ok := issued.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.True(t, ok)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
			assert.Nil(t, h.tokenResponseDetails(refreshed))
		})
	}
}

func TestCredentialEndpointDerivedDetailAfterDownscopedRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			issued := h.issue(url.Values{
				consts.FormParameterScope:                []string{"pid mdl " + consts.ScopeOffline},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}, "pid", "mdl", consts.ScopeOffline)

			refreshToken, ok := issued.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.True(t, ok)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
				consts.FormParameterScope:        []string{"pid " + consts.ScopeOffline},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			dropped := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "mdl",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			kept := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Len(t, h.tokenResponseDetails(issued), 2)
			assert.Len(t, h.tokenResponseDetails(refreshed), 1)
			assert.Equal(t, http.StatusBadRequest, dropped.Code, dropped.Body.String())
			assert.Equal(t, "unknown_credential_identifier", credentialError(t, dropped))
			assert.Equal(t, http.StatusOK, kept.Code, kept.Body.String())
		})
	}
}

func TestCredentialEndpointJWTAccessToken(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, true)

			token := h.issueDetails().GetAccessToken()

			rw := h.send(h.dpopRequest(token, h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			_, stateless, err := h.provider.IntrospectToken(h.ctx, token, AccessToken, h.session())
			require.NoError(t, err)

			_, introspected, err := h.provider.IntrospectToken(context.WithValue(h.ctx, SkipStatelessIntrospectionContextKey, true), token, AccessToken, h.session())
			require.NoError(t, err)
			require.NoError(t, h.memory.RevokeAccessToken(h.ctx, introspected.GetID()))

			revoked := h.send(h.dpopRequest(token, h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.True(t, jwt.IsSignedJWT(token))
			assert.Contains(t, stateless.GetGrantedAudience(), testCredentialIssuer)
			assert.Equal(t, []string{"pid"}, CredentialConfigurationIDs(stateless.GetGrantedAuthorizationDetails()))
			assert.Equal(t, []any{"pid"}, stateless.GetGrantedAuthorizationDetails()[0].Extra[CredentialMemberIdentifiers])
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
			assert.Equal(t, http.StatusUnauthorized, revoked.Code)
			assert.Equal(t, "invalid_token", credentialError(t, revoked))
		})
	}
}

func TestCredentialEndpointHolderKeyIsBare(t *testing.T) {
	h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

	token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

	holder := newCredentialHolderKey(t)

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: &jose.JSONWebKey{Key: holder, KeyID: "wallet-key", Algorithm: string(jose.ES256), Use: "sig"}},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(jose.ContentType(consts.JSONWebTokenTypeOpenID4VCIProof)),
	)
	require.NoError(t, err)

	proof, err := josejwt.Signed(signer).Claims(map[string]any{
		consts.ClaimAudience: testCredentialIssuer,
		consts.ClaimIssuedAt: time.Now().Unix(),
		consts.ClaimNonce:    h.nonce(),
	}).Serialize()
	require.NoError(t, err)

	rw := h.send(h.dpopRequest(token, h.body(map[string]any{
		CredentialMemberConfigurationID: "pid",
		"proofs":                        map[string]any{"jwt": []string{proof}},
	}), ""))

	credentials := credentialResponseCredentials(t, rw)
	require.Len(t, credentials, 1)

	verified := h.verify(credentials[0], holder)

	assert.Equal(t, http.StatusOK, rw.Code)
	assert.Equal(t, credentialPublicJWK(t, &holder.PublicKey), verified.Payload["cnf"].(map[string]any)["jwk"])
	assert.Empty(t, h.datasets.calls[0].key.KeyID)
	assert.Empty(t, h.datasets.calls[0].key.Use)
	assert.Empty(t, h.datasets.calls[0].key.Algorithm)
}

func TestCredentialEndpointAudienceRestricted(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			h.memory.Clients[testCredentialClientID].(*DefaultClient).Resource = []string{"https://rs.example.com"}

			code := h.authorize(url.Values{
				consts.FormParameterScope:    []string{"pid"},
				consts.FormParameterResource: []string{"https://rs.example.com"},
			}, "pid")

			issued, err := h.token(url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: []string{code},
				consts.FormParameterRedirectURI:       []string{testCredentialRedirectURI},
				consts.FormParameterResource:          []string{"https://rs.example.com"},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(issued.GetAccessToken(), h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Equal(t, http.StatusUnauthorized, rw.Code)
			assert.Equal(t, "invalid_token", credentialError(t, rw))
			assert.Empty(t, h.datasets.calls)
		})
	}
}

func TestCredentialEndpointBearerRefused(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			bearer := func() string {
				code := h.authorize(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid")

				issued, err := h.token(url.Values{
					consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
					consts.FormParameterAuthorizationCode: []string{code},
					consts.FormParameterRedirectURI:       []string{testCredentialRedirectURI},
				}, "", nil)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return issued.GetAccessToken()
			}

			body := func() string {
				return h.body(map[string]any{
					CredentialMemberConfigurationID: "pid",
					"proofs":                        map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
				})
			}

			long := bearer()

			refused := h.send(h.bearerRequest(long, body()))

			h.config.CredentialIssuer.AllowBearerAccessTokens = true

			longLived := h.send(h.bearerRequest(long, body()))

			h.config.AccessTokenLifespan = 5 * time.Minute

			allowed := h.send(h.bearerRequest(bearer(), body()))

			assert.Equal(t, http.StatusUnauthorized, refused.Code)
			assert.Equal(t, "invalid_token", credentialError(t, refused))
			assert.Contains(t, refused.Header().Get(consts.HeaderWWWAuthenticate), "invalid_token")
			assert.Equal(t, http.StatusUnauthorized, longLived.Code)
			assert.Equal(t, "invalid_token", credentialError(t, longLived))
			assert.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
			assert.Len(t, h.datasets.calls, 1)
		})
	}
}

func TestCredentialEndpointMTLSBound(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			h.memory.Clients[testCredentialClientID].(*DefaultClient).TLSClientCertificateBoundAccessTokens = true

			cert := gen.MustCertificate(gen.CertificateOptions{})

			code := h.authorize(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid")

			issued, err := h.token(url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: []string{code},
				consts.FormParameterRedirectURI:       []string{testCredentialRedirectURI},
			}, "", cert)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			r := h.bearerRequest(issued.GetAccessToken(), h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}))
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

			rw := h.send(r)

			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
		})
	}
}

func TestCredentialEndpointDPoPNonce(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

			h.config.DPoPNonceRequired = true

			body := func() string {
				return h.body(map[string]any{
					CredentialMemberConfigurationID: "pid",
					"proofs":                        map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
				})
			}

			challenged := h.send(h.dpopRequest(token, body(), ""))

			nonce := challenged.Header().Get(consts.HeaderDPoPNonce)

			rw := h.send(h.dpopRequest(token, body(), nonce))

			assert.Equal(t, http.StatusUnauthorized, challenged.Code)
			assert.Equal(t, "use_dpop_nonce", credentialError(t, challenged))
			assert.NotEmpty(t, nonce)
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.NotEmpty(t, rw.Header().Get(consts.HeaderDPoPNonce))
		})
	}
}

type credentialHarness struct {
	t        *testing.T
	ctx      context.Context
	provider *Fosite
	config   *Config
	memory   *storage.MemoryStore
	datasets *testCredentialDatasets
	pki      *testCredentialPKI
	dpop     *jose.JSONWebKey
	jwt      bool
	jti      int
}

type testCredentialDatasetCall struct {
	index int
	key   *jose.JSONWebKey
}

type testCredentialDatasets struct {
	calls  []testCredentialDatasetCall
	err    error
	failAt *int
}

func (d *testCredentialDatasets) GetCredentialDataset(_ context.Context, _ CredentialRequester, _ *CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (*CredentialDataset, error) {
	d.calls = append(d.calls, testCredentialDatasetCall{index: index, key: holderKey})

	if d.failAt != nil && *d.failAt == index {
		return nil, errors.New("no dataset at index")
	}

	if d.err != nil {
		return nil, d.err
	}

	return &CredentialDataset{
		Claims: map[string]any{
			"given_name":  "Arthur",
			"family_name": "Dent",
			"status":      map[string]any{"status_list": map[string]any{"idx": index, "uri": testCredentialStatusURI}},
		},
		Disclosable: []claimspath.Pointer{{claimspath.Key("given_name")}},
	}, nil
}

type testCredentialPKI struct {
	root    *x509.Certificate
	rootKey crypto.Signer
	leaf    *x509.Certificate
	leafKey crypto.Signer
	alg     jose.SignatureAlgorithm
	err     error
	calls   int
	failAt  *int
}

func (p *testCredentialPKI) GetCredentialSigningKey(_ context.Context, _ string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	p.calls++

	if p.failAt != nil && *p.failAt == p.calls-1 {
		return nil, "", nil, errors.New("no key for the call")
	}

	return p.leafKey, p.alg, []*x509.Certificate{p.leaf}, p.err
}

func (p *testCredentialPKI) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return []*x509.Certificate{p.root}, nil
}

func newCredentialHarness(t *testing.T, stores func() (any, *storage.MemoryStore), profile bool) *credentialHarness {
	t.Helper()

	store, memory := stores()

	pki := newTestCredentialPKI(t)
	datasets := &testCredentialDatasets{}

	config := &Config{
		Issuer:                        testCredentialIssuer,
		GlobalSecret:                  []byte("some-cool-secret-that-is-32bytes"),
		DPoPEnabled:                   true,
		MTLSEnabled:                   true,
		EnforceJWTProfileAccessTokens: profile,
		CredentialIssuer: &CredentialIssuerConfig{
			Configurations: []*CredentialConfiguration{
				{
					ID:                                   "pid",
					Scope:                                "pid",
					VCT:                                  testCredentialVCT,
					CredentialSigningAlgValuesSupported:  []string{string(jose.ES256)},
					CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK},
				},
				{
					ID:                                   "mdl",
					Scope:                                "mdl",
					VCT:                                  "urn:example:mdl",
					CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK},
				},
				{
					ID:    "plain",
					Scope: "plain",
					VCT:   "urn:example:plain",
				},
			},
			BatchSize: 3,
			Keys:      pki,
			Datasets:  datasets,
		},
	}

	config.AuthorizationDetailsTypeHandlers = []AuthorizationDetailsTypeHandler{&OpenIDCredentialAuthorizationDetailsTypeHandler{Config: config}}
	config.CredentialIssuer.Strategy = compose.NewOpenID4VCIStrategy(config)

	strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	factories := []compose.Factory{
		compose.OpenID4VCIFactory,
		compose.OpenID4VCIPreAuthorizedCodeFactory,
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
	}

	if profile {
		factories = append(factories, compose.OAuth2StatelessJWTIntrospectionFactory)
	}

	factories = append(factories,
		compose.OAuth2TokenIntrospectionFactory,
		compose.DPoPAuthorizeFactory,
		compose.DPoPTokenFactory,
		compose.RFC8705Factory,
	)

	provider, ok := compose.Compose(config, store, &compose.CommonStrategy{CoreStrategy: hoauth2.NewCoreStrategy(config, "", strategy), Strategy: strategy}, factories...).(*Fosite)
	require.True(t, ok)

	memory.Clients[testCredentialClientID] = &DefaultClient{
		ID:            testCredentialClientID,
		ClientSecret:  NewPlainTextClientSecret(testCredentialClientSecret),
		RedirectURIs:  []string{testCredentialRedirectURI},
		ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:        []string{"pid", "mdl", "plain", consts.ScopeOffline},
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return &credentialHarness{
		t:        t,
		ctx:      t.Context(),
		provider: provider,
		config:   config,
		memory:   memory,
		datasets: datasets,
		pki:      pki,
		dpop:     &jose.JSONWebKey{Key: key, Algorithm: string(jose.ES256)},
		jwt:      profile,
	}
}

func (h *credentialHarness) session() Session {
	if h.jwt {
		return &hoauth2.JWTSession{JWTClaims: &jwt.JWTClaims{Subject: "peter"}, JWTHeader: &jwt.Headers{}, Subject: "peter"}
	}

	return &DefaultSession{Subject: "peter"}
}

func (h *credentialHarness) authorize(extra url.Values, scopes ...string) string {
	h.t.Helper()

	form := url.Values{
		consts.FormParameterClientID:     []string{testCredentialClientID},
		consts.FormParameterResponseType: []string{consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:  []string{testCredentialRedirectURI},
		consts.FormParameterState:        []string{"abcdefghijklmnop"},
	}

	for k, v := range extra {
		form[k] = v
	}

	requester, err := h.provider.NewAuthorizeRequest(h.ctx, httptest.NewRequest(http.MethodGet, testCredentialIssuer+"/authorize?"+form.Encode(), nil))
	require.NoError(h.t, ErrorToDebugRFC6749Error(err))

	for _, scope := range scopes {
		requester.GrantScope(scope)
	}

	for _, resource := range requester.GetRequestedResource() {
		requester.GrantResource(resource)
	}

	requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())

	responder, err := h.provider.NewAuthorizeResponse(h.ctx, requester, h.session())
	require.NoError(h.t, ErrorToDebugRFC6749Error(err))

	return responder.GetCode()
}

func (h *credentialHarness) token(form url.Values, proof string, cert *x509.Certificate) (AccessResponder, error) {
	h.t.Helper()

	r := httptest.NewRequest(http.MethodPost, testCredentialTokenURL, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.SetBasicAuth(testCredentialClientID, testCredentialClientSecret)

	if proof != "" {
		r.Header.Set(consts.HeaderDPoP, proof)
	}

	if cert != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}

	access, err := h.provider.NewAccessRequest(h.ctx, r, h.session())
	if err != nil {
		return nil, err
	}

	return h.provider.NewAccessResponse(h.ctx, access)
}

func (h *credentialHarness) issue(extra url.Values, scopes ...string) AccessResponder {
	h.t.Helper()

	code := h.authorize(extra, scopes...)

	issued, err := h.token(url.Values{
		consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
		consts.FormParameterAuthorizationCode: []string{code},
		consts.FormParameterRedirectURI:       []string{testCredentialRedirectURI},
	}, h.tokenProof(), nil)
	require.NoError(h.t, ErrorToDebugRFC6749Error(err))

	return issued
}

func (h *credentialHarness) issueDetails() AccessResponder {
	h.t.Helper()

	return h.issue(url.Values{
		consts.FormParameterScope:                []string{consts.ScopeOffline},
		consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
	}, consts.ScopeOffline)
}

func (h *credentialHarness) tokenResponseDetails(response AccessResponder) []any {
	h.t.Helper()

	rw := httptest.NewRecorder()

	h.provider.WriteAccessResponse(h.ctx, rw, nil, response)

	body := map[string]any{}

	require.NoError(h.t, json.Unmarshal(rw.Body.Bytes(), &body))

	details, _ := body[consts.AccessResponseAuthorizationDetails].([]any)

	return details
}

func (h *credentialHarness) nextJTI() string {
	h.jti++

	return fmt.Sprintf("jti-%d", h.jti)
}

func (h *credentialHarness) dpopProof(htu string, claims map[string]any) string {
	h.t.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: h.dpop},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(jose.ContentType(consts.JSONWebTokenTypeDPoP)),
	)
	require.NoError(h.t, err)

	all := map[string]any{
		consts.ClaimJWTID:      h.nextJTI(),
		consts.ClaimHTTPMethod: http.MethodPost,
		consts.ClaimHTTPURI:    htu,
		consts.ClaimIssuedAt:   h.now().Unix(),
	}

	for k, v := range claims {
		all[k] = v
	}

	proof, err := josejwt.Signed(signer).Claims(all).Serialize()
	require.NoError(h.t, err)

	return proof
}

func (h *credentialHarness) now() time.Time {
	if h.config.Clock != nil {
		return h.config.Clock.Now()
	}

	return time.Now()
}

func (h *credentialHarness) tokenProof() string {
	return h.dpopProof(testCredentialTokenURL, nil)
}

func (h *credentialHarness) nonce() string {
	h.t.Helper()

	response, err := h.provider.NewCredentialNonceResponse(h.ctx, httptest.NewRequest(http.MethodPost, testCredentialNonceURL, nil))
	require.NoError(h.t, err)

	return response.CNonce
}

func (h *credentialHarness) keyProof(key *ecdsa.PrivateKey, nonce, audience string) string {
	h.t.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(jose.ContentType(consts.JSONWebTokenTypeOpenID4VCIProof)),
	)
	require.NoError(h.t, err)

	proof, err := josejwt.Signed(signer).Claims(map[string]any{
		consts.ClaimAudience: audience,
		consts.ClaimIssuedAt: time.Now().Unix(),
		consts.ClaimNonce:    nonce,
	}).Serialize()
	require.NoError(h.t, err)

	return proof
}

func (h *credentialHarness) proofs(n int) map[string]any {
	h.t.Helper()

	proofs := make([]string, n)

	for i := range proofs {
		proofs[i] = h.keyProof(newCredentialHolderKey(h.t), h.nonce(), testCredentialIssuer)
	}

	return map[string]any{"jwt": proofs}
}

func (h *credentialHarness) body(members map[string]any) string {
	h.t.Helper()

	data, err := json.Marshal(members)
	require.NoError(h.t, err)

	return string(data)
}

func (h *credentialHarness) bearerRequest(token, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, testCredentialEndpoint, strings.NewReader(body))
	r.Header.Set(consts.HeaderContentType, consts.MediaTypeApplicationJSON)
	r.Header.Set(consts.HeaderAuthorization, "Bearer "+token)

	return r
}

func (h *credentialHarness) dpopRequest(token, body, nonce string) *http.Request {
	h.t.Helper()

	return h.dpopRequestAt(testCredentialEndpoint, token, body, nonce)
}

func (h *credentialHarness) dpopRequestAt(endpoint, token, body, nonce string) *http.Request {
	h.t.Helper()

	sum := sha256.Sum256([]byte(token))

	claims := map[string]any{"ath": base64.RawURLEncoding.EncodeToString(sum[:])}

	if nonce != "" {
		claims[consts.ClaimNonce] = nonce
	}

	r := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	r.Header.Set(consts.HeaderContentType, consts.MediaTypeApplicationJSON)
	r.Header.Set(consts.HeaderAuthorization, "DPoP "+token)
	r.Header.Set(consts.HeaderDPoP, h.dpopProof(endpoint, claims))

	return r
}

func (h *credentialHarness) send(r *http.Request) *httptest.ResponseRecorder {
	h.t.Helper()

	rw := httptest.NewRecorder()

	request, err := h.provider.NewCredentialRequest(h.ctx, r, h.session())
	if err != nil {
		h.provider.WriteCredentialError(h.ctx, rw, r, err)

		return rw
	}

	response, err := h.provider.NewCredentialResponse(h.ctx, request)
	if err != nil {
		h.provider.WriteCredentialError(h.ctx, rw, r, err)

		return rw
	}

	h.provider.WriteCredentialResponse(h.ctx, rw, r, request, response)

	return rw
}

func (h *credentialHarness) verify(credential string, holder *ecdsa.PrivateKey) *sdjwtvc.VerifiedCredential {
	h.t.Helper()

	kb, err := sdjwt.CreateKeyBinding(credential, &sdjwt.KeyBindingOptions{
		Key:       holder,
		Algorithm: jose.ES256,
		Audience:  "https://verifier.example.com",
		Nonce:     "verifier-nonce",
	})
	require.NoError(h.t, err)

	verified, err := (&sdjwtvc.Verifier{Anchors: h.pki, Policy: sdjwtvc.Policy{AllowUncheckedStatus: true}}).Verify(h.ctx, credential+kb, &sdjwt.KeyBindingPolicy{Audience: "https://verifier.example.com", Nonce: "verifier-nonce"})
	require.NoError(h.t, err)

	return verified
}

func newTestCredentialPKI(t *testing.T) *testCredentialPKI {
	t.Helper()

	rootKey, root := newTestCredentialCertificate(t, "Root", nil, nil)
	leafKey, leaf := newTestCredentialCertificate(t, "Leaf", root, rootKey)

	return &testCredentialPKI{root: root, rootKey: rootKey, leaf: leaf, leafKey: leafKey, alg: jose.ES256}
}

func newTestCredentialCertificate(t *testing.T, name string, parent *x509.Certificate, parentKey crypto.Signer) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key, signTestCredentialCertificate(t, key, name, parent, parentKey)
}

func signTestCredentialCertificate(t *testing.T, key crypto.Signer, name string, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	now := time.Now()

	template := &x509.Certificate{
		SerialNumber:          serial,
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

	return certificate
}

func newCredentialHolderKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func credentialPublicJWK(t *testing.T, key any) map[string]any {
	t.Helper()

	data, err := json.Marshal(&jose.JSONWebKey{Key: key})
	require.NoError(t, err)

	var decoded map[string]any

	require.NoError(t, json.Unmarshal(data, &decoded))

	return decoded
}

func credentialResponseBody(t *testing.T, rw *httptest.ResponseRecorder) map[string]any {
	t.Helper()

	var body map[string]any

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body), rw.Body.String())

	return body
}

func credentialResponseCredentials(t *testing.T, rw *httptest.ResponseRecorder) (credentials []string) {
	t.Helper()

	items, ok := credentialResponseBody(t, rw)["credentials"].([]any)
	require.True(t, ok, rw.Body.String())

	for _, item := range items {
		credential, ok := item.(map[string]any)["credential"].(string)
		require.True(t, ok)

		credentials = append(credentials, credential)
	}

	return credentials
}

func credentialError(t *testing.T, rw *httptest.ResponseRecorder) string {
	t.Helper()

	value, _ := credentialResponseBody(t, rw)["error"].(string)

	return value
}

func credentialHeader(t *testing.T, credential string) map[string]any {
	t.Helper()

	segment, _, _ := strings.Cut(credential, ".")

	data, err := base64.RawURLEncoding.DecodeString(segment)
	require.NoError(t, err)

	var header map[string]any

	require.NoError(t, json.Unmarshal(data, &header))

	return header
}

func credentialNumbers(values []any) []any {
	numbers := make([]any, len(values))

	for i, value := range values {
		numbers[i] = json.Number(fmt.Sprint(value))
	}

	return numbers
}
