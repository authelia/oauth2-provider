// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestIsHAIPProfileClient(t *testing.T) {
	testCases := []struct {
		name   string
		client Client
		haip   bool
		fapi2  bool
	}{
		{"ShouldHoldAMarkedClient", newHAIPClient(true), true, true},
		{"ShouldNotHoldAnUnmarkedClient", newHAIPClient(false), false, false},
		{"ShouldNotHoldAPlainClient", &DefaultRegisteredClient{DefaultClient: &DefaultClient{}}, false, false},
		{"ShouldNotHoldAFAPI2Client", newFAPI2Client(), false, true},
		{"ShouldNotHoldANilClient", nil, false, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.haip, IsHAIPProfileClient(tc.client))
			assert.Equal(t, tc.fapi2, IsFAPI2SecurityProfileClient(tc.client))
		})
	}
}

func TestCheckEndpointAuthMethod_HAIP(t *testing.T) {
	f := &Fosite{Config: &Config{}}

	testCases := []struct {
		name   string
		client Client
		method string
		err    string
	}{
		{"ShouldAcceptAttestation", newHAIPClient(true), consts.ClientAuthMethodAttestJWTClientAuth, ""},
		{"ShouldAcceptPrivateKeyJWT", newHAIPClient(true), consts.ClientAuthMethodPrivateKeyJWT, ""},
		{"ShouldAcceptTLSClientAuth", newHAIPClient(true), consts.ClientAuthMethodTLSClientAuth, ""},
		{"ShouldAcceptSelfSignedTLSClientAuth", newHAIPClient(true), consts.ClientAuthMethodSelfSignedTLSClientAuth, ""},
		{"ShouldRefuseNone", newHAIPClient(true), consts.ClientAuthMethodNone, "The client with id 'haip-client' is held to HAIP 1.0, which permits only the client authentication methods 'attest_jwt_client_auth', 'private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth'."},
		{"ShouldRefuseClientSecretBasic", newHAIPClient(true), consts.ClientAuthMethodClientSecretBasic, "held to HAIP 1.0"},
		{"ShouldRefuseClientSecretPost", newHAIPClient(true), consts.ClientAuthMethodClientSecretPost, "held to HAIP 1.0"},
		{"ShouldRefuseClientSecretJWT", newHAIPClient(true), consts.ClientAuthMethodClientSecretJWT, "held to HAIP 1.0"},
		{"ShouldRefuseAttestationForAFAPI2Client", newFAPI2Client(), consts.ClientAuthMethodAttestJWTClientAuth, "The client with id 'fapi2-client' is held to the FAPI 2.0 Security Profile, which permits only the client authentication methods 'private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth'."},
	}

	for _, strategy := range []EndpointClientAuthStrategy{&TokenEndpointClientAuthStrategy{}, &RevocationEndpointClientAuthStrategy{}} {
		for _, tc := range testCases {
			t.Run(strategy.Name()+"/"+tc.name, func(t *testing.T) {
				err := f.checkEndpointAuthMethod(t.Context(), tc.client, tc.method, strategy)

				if tc.err == "" {
					assert.NoError(t, err)

					return
				}

				require.ErrorIs(t, err, ErrInvalidClient)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.err)
			})
		}
	}
}

func TestHAIPProfileClient_FAPI2Rules(t *testing.T) {
	config := &Config{AuthorizeCodeLifespan: time.Hour, PushedAuthorizeContextLifespan: time.Hour}
	f := &Fosite{Config: config}

	haip := newHAIPClient(true)

	assert.Equal(t, FAPI2SecurityProfileMaximumAuthorizeCodeLifespan, GetAuthorizeCodeLifespan(t.Context(), config, haip))
	assert.Equal(t, FAPI2SecurityProfileMaximumPushedAuthorizeContextLifespan, GetPushedAuthorizeContextLifespan(t.Context(), config, haip))
	assert.True(t, IsSenderConstrainedAccessTokenEnforced(t.Context(), config, haip))
	assert.True(t, f.RequireRedirectURIPushedAuthorizationRequest(t.Context(), haip))

	public := newHAIPClient(true)
	public.Public = true

	assert.ErrorIs(t, f.checkEndpointAuthMethod(t.Context(), public, consts.ClientAuthMethodNone, &TokenEndpointClientAuthStrategy{}), ErrInvalidClient)

	plain := newHAIPClient(false)

	assert.Equal(t, time.Hour, GetAuthorizeCodeLifespan(t.Context(), config, plain))
	assert.Equal(t, time.Hour, GetPushedAuthorizeContextLifespan(t.Context(), config, plain))
	assert.False(t, IsSenderConstrainedAccessTokenEnforced(t.Context(), config, plain))
}

func TestHAIPProfileClient_Cryptography(t *testing.T) {
	config := &Config{}

	assert.Nil(t, SecurityProfileSigningAlgValues(t.Context(), config, newHAIPClient(true)))
	assert.Equal(t, FAPI2SecurityProfileSigningAlgValues, SecurityProfileSigningAlgValues(t.Context(), config, newFAPI2Client()))
	assert.Equal(t, FAPI2SecurityProfileSigningAlgValues, SecurityProfileSigningAlgValues(t.Context(), &Config{FAPI2SecurityProfile: true}, newHAIPClient(true)))

	algs := []string{string(jose.ES256), string(jose.RS256), consts.JSONWebTokenAlgNone}

	assert.Equal(t, []string{string(jose.ES256), string(jose.RS256)}, FilterSecurityProfileSigningAlgValues(t.Context(), config, newHAIPClient(true), algs))
	assert.Equal(t, algs, FilterSecurityProfileSigningAlgValues(t.Context(), config, newHAIPClient(false), algs))
	assert.Len(t, SecurityProfileEncodeOptions(t.Context(), config, newHAIPClient(true)), 1)
	assert.Nil(t, SecurityProfileEncodeOptions(t.Context(), config, newHAIPClient(false)))
}

func TestHAIPProfileClient_UnsignedRequestObject(t *testing.T) {
	claims := jwt.MapClaims{
		consts.FormParameterScope:        consts.ScopeOpenID,
		consts.FormParameterState:        "some-state-value-that-is-long-enough",
		consts.FormParameterClientID:     "haip-client",
		consts.FormParameterResponseType: consts.ResponseTypeAuthorizationCodeFlow,
		consts.ClaimIssuer:               "haip-client",
		consts.ClaimAudience:             []string{"https://auth.example.com"},
	}

	assertion := mustGenerateRequestObjectJWS(t, claims, nil, &jose.JSONWebKey{Key: jwt.UnsafeAllowNoneSignatureType})

	testCases := []struct {
		name string
		haip bool
		err  error
	}{
		{"ShouldPassUnsignedRequestObjectForPlainClient", false, nil},
		{"ShouldFailUnsignedRequestObjectForHAIPClient", true, ErrInvalidRequestObject},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newHAIPClient(tc.haip)
			client.RequestObjectSigningAlg = consts.JSONWebTokenAlgNone

			r := &AuthorizeRequest{
				Client: client,
				Form: url.Values{
					consts.FormParameterScope:        {consts.ScopeOpenID},
					consts.FormParameterClientID:     {"haip-client"},
					consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
					consts.FormParameterRequest:      {assertion},
				},
			}

			config := &Config{Issuer: "https://auth.example.com", JWKSFetcherStrategy: NewDefaultJWKSFetcherStrategy()}
			config.JWTStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{})}

			err := (&Fosite{Config: config}).authorizeRequestParametersFromJAR(t.Context(), r, false)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			}
		})
	}
}

type testHAIPClient struct {
	*DefaultRegisteredClient

	haip bool
}

func (c *testHAIPClient) GetHAIPProfile() bool {
	return c.haip
}

func newHAIPClient(haip bool) *testHAIPClient {
	return &testHAIPClient{
		DefaultRegisteredClient: &DefaultRegisteredClient{
			DefaultClient: &DefaultClient{
				ID:            "haip-client",
				RedirectURIs:  []string{testFAPI2RedirectURI},
				ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
			},
		},
		haip: haip,
	}
}

var (
	_ HAIPProfileClient = (*testHAIPClient)(nil)
)
