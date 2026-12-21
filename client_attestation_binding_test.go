// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestClientAttestationBinding(t *testing.T) {
	t.Run("ShouldBindUnboundSession", func(t *testing.T) {
		f := newAttestationBindingFixture(t, &DefaultSession{})

		requester, err := f.request(f.attestationRequest())

		require.NoError(t, err)
		assert.Equal(t, f.thumbprint, requester.GetSession().(ClientAttestationBoundSession).GetClientAttestationJWKThumbprint())
	})

	t.Run("ShouldAcceptBoundSessionWithSameKey", func(t *testing.T) {
		f := newAttestationBindingFixture(t, nil)
		f.grant.session = &DefaultSession{ClientAttestationJWKThumbprint: f.thumbprint}

		requester, err := f.request(f.attestationRequest())

		require.NoError(t, err)
		assert.Equal(t, f.thumbprint, requester.GetSession().(ClientAttestationBoundSession).GetClientAttestationJWKThumbprint())
	})

	t.Run("ShouldFailBoundSessionWithOtherKey", func(t *testing.T) {
		f := newAttestationBindingFixture(t, &DefaultSession{ClientAttestationJWKThumbprint: "another-thumbprint"})

		_, err := f.request(f.attestationRequest())

		assertAttestationError(t, err, "invalid_grant", "different client instance key")
	})

	t.Run("ShouldFailBoundSessionWithPrivateKeyJWT", func(t *testing.T) {
		f := newAttestationBindingFixture(t, nil)
		f.grant.session = &DefaultSession{ClientAttestationJWKThumbprint: f.thumbprint}

		assertionKey := newAttestationTestKey(t)

		f.client.TokenEndpointAuthMethod = consts.ClientAuthMethodPrivateKeyJWT
		f.client.TokenEndpointAuthSigningAlg = "ES256"
		f.client.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &assertionKey.PublicKey, KeyID: "assertion", Algorithm: "ES256", Use: "sig"}}}

		form := url.Values{
			consts.FormParameterGrantType:           {consts.GrantTypeClientCredentials},
			consts.FormParameterClientID:            {attestationTestClientID},
			consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			consts.FormParameterClientAssertion: {signAttestationTestJWT(t, assertionKey, map[string]any{"alg": "ES256", "kid": "assertion"}, map[string]any{
				"iss": attestationTestClientID,
				"sub": attestationTestClientID,
				"aud": attestationTestIssuer,
				"jti": "binding-assertion",
				"iat": attestationTestNow.Unix(),
				"exp": attestationTestNow.Add(time.Minute).Unix(),
			})},
		}

		requester, err := f.request(f.fixture.request("", "", form))

		require.NotNil(t, requester)
		assert.Equal(t, consts.ClientAuthMethodPrivateKeyJWT, GetClientAuthenticationMethod(requester))
		assertAttestationError(t, err, "invalid_grant", "not authenticated with a client attestation")
	})

	t.Run("ShouldFailBoundSessionAfterConfigurationRemoved", func(t *testing.T) {
		f := newAttestationBindingFixture(t, nil)
		f.grant.session = &DefaultSession{ClientAttestationJWKThumbprint: f.thumbprint}
		f.fixture.config.attestation = nil
		f.client.TokenEndpointAuthMethod = consts.ClientAuthMethodClientSecretPost

		form := f.fixture.form()
		form.Set(consts.FormParameterClientSecret, "secret")

		_, err := f.request(f.fixture.request("", "", form))

		assertAttestationError(t, err, "invalid_grant", "not authenticated with a client attestation")
	})

	t.Run("ShouldFailSessionWithoutBinding", func(t *testing.T) {
		f := newAttestationBindingFixture(t, &attestationBindingPlainSession{Session: &DefaultSession{}})

		_, err := f.request(f.attestationRequest())

		assertAttestationError(t, err, "server_error", "ClientAttestationBoundSession")
	})

	t.Run("ShouldPassSessionWithoutBindingWithoutAttestation", func(t *testing.T) {
		f := newAttestationBindingFixture(t, &attestationBindingPlainSession{Session: &DefaultSession{}})
		f.client.TokenEndpointAuthMethod = consts.ClientAuthMethodClientSecretPost

		form := f.fixture.form()
		form.Set(consts.FormParameterClientSecret, "secret")

		_, err := f.request(f.fixture.request("", "", form))

		require.NoError(t, err)
	})
}

type attestationBindingPlainSession struct {
	Session
}

type attestationBindingGrant struct {
	TokenEndpointHandler

	session Session
}

func (h *attestationBindingGrant) HandleTokenEndpointRequest(_ context.Context, requester AccessRequester) error {
	requester.SetSession(h.session)

	return nil
}

func (h *attestationBindingGrant) CanSkipClientAuth(_ context.Context, _ AccessRequester) bool {
	return false
}

func (h *attestationBindingGrant) CanHandleTokenEndpointRequest(_ context.Context, requester AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(consts.GrantTypeClientCredentials)
}

type attestationBindingFixture struct {
	t *testing.T

	fixture    *attestationTestFixture
	client     *DefaultJARClient
	grant      *attestationBindingGrant
	thumbprint string
}

func newAttestationBindingFixture(t *testing.T, session Session) *attestationBindingFixture {
	t.Helper()

	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	grant := &attestationBindingGrant{session: session}

	f.config.TokenEndpointHandlers = TokenEndpointHandlers{grant}

	return &attestationBindingFixture{t: t, fixture: f, client: f.client.DefaultJARClient, grant: grant, thumbprint: f.thumbprint}
}

func (f *attestationBindingFixture) attestationRequest() *http.Request {
	return f.fixture.request(f.fixture.attestation(nil, nil), f.fixture.pop(nil, nil, nil), f.fixture.form())
}

func (f *attestationBindingFixture) request(r *http.Request) (AccessRequester, error) {
	return f.fixture.provider.NewAccessRequest(f.t.Context(), r, &DefaultSession{})
}
