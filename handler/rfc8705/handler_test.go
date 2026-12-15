// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8705

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
)

func TestHandlerBindAccessRequest(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})
	x5t := oauth2.X509CertificateSHA256Thumbprint(cert)

	testCases := []struct {
		name     string
		disabled bool
		enforce  bool
		client   *oauth2.DefaultClient
		session  oauth2.Session
		bound    string
		cert     *x509.Certificate
		expected string
		err      error
	}{
		{name: "ShouldBindTheCertificate", client: &oauth2.DefaultClient{TLSClientCertificateBoundAccessTokens: true}, cert: cert, expected: x5t},
		{name: "ShouldBindTheCertificateWhenEnforced", enforce: true, client: &oauth2.DefaultClient{}, cert: cert, expected: x5t},
		{name: "ShouldBindTheCertificateForAPublicClient", client: &oauth2.DefaultClient{Public: true, TLSClientCertificateBoundAccessTokens: true}, cert: cert, expected: x5t},
		{name: "ShouldBindTheCertificateToAnOpenIDSession", client: &oauth2.DefaultClient{TLSClientCertificateBoundAccessTokens: true}, session: openid.NewDefaultSession(), cert: cert, expected: x5t},
		{name: "ShouldRejectAMissingRequiredCertificate", client: &oauth2.DefaultClient{TLSClientCertificateBoundAccessTokens: true}, err: oauth2.ErrInvalidRequest},
		{name: "ShouldRejectAnotherCertificateForABoundSession", client: &oauth2.DefaultClient{}, bound: x5t, cert: gen.MustCertificate(gen.CertificateOptions{SerialNumber: 2}), expected: x5t, err: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectAMissingCertificateForABoundSession", client: &oauth2.DefaultClient{}, bound: x5t, expected: x5t, err: oauth2.ErrInvalidRequest},
		{name: "ShouldIgnoreAnUnboundRequest", client: &oauth2.DefaultClient{}},
		{name: "ShouldIgnoreAnIncidentalCertificate", client: &oauth2.DefaultClient{}, cert: cert},
		{name: "ShouldSkipWhenDisabled", disabled: true, client: &oauth2.DefaultClient{TLSClientCertificateBoundAccessTokens: true}, cert: cert},
		{name: "ShouldRejectASessionWithoutBindingSupport", client: &oauth2.DefaultClient{TLSClientCertificateBoundAccessTokens: true}, session: &unboundSession{}, cert: cert, err: oauth2.ErrServerError},
		{name: "ShouldRejectASessionWithoutBindingSupportWhenEnforced", enforce: true, client: &oauth2.DefaultClient{}, session: &unboundSession{}, cert: cert, err: oauth2.ErrServerError},
		{name: "ShouldIgnoreAnIncidentalCertificateForASessionWithoutBindingSupport", client: &oauth2.DefaultClient{}, session: &unboundSession{}, cert: cert},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := tc.session
			if session == nil {
				session = &oauth2.DefaultSession{}
			}

			bindable, ok := session.(oauth2.MTLSBoundSession)
			if ok && tc.bound != "" {
				bindable.SetClientCertificateSHA256Thumbprint(tc.bound)
			}

			request := oauth2.NewAccessRequest(session)
			request.Client = tc.client

			err := newTestHandler(!tc.disabled, tc.enforce).BindAccessRequest(ctxWithCertificate(t, tc.cert), request)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}

			if ok {
				assert.Equal(t, tc.expected, bindable.GetClientCertificateSHA256Thumbprint())
			}
		})
	}
}

func TestHandlerBindsCertificateWhenCrossDeviceSenderConstraintIsEnforced(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})

	testCases := []struct {
		name     string
		config   *oauth2.Config
		grant    oauth2.GrantType
		dpop     bool
		expected bool
	}{
		{name: "ShouldBindADeviceCodeGrant", config: &oauth2.Config{MTLSEnabled: true, RFC8628EnforceSenderConstrainedAccessTokens: true}, grant: oauth2.GrantTypeDeviceCode, expected: true},
		{name: "ShouldBindACIBAGrant", config: &oauth2.Config{MTLSEnabled: true, CIBAEnforceSenderConstrainedAccessTokens: true}, grant: oauth2.GrantTypeCIBA, expected: true},
		{name: "ShouldNotBindADeviceCodeGrantWhenOnlyCIBAIsEnforced", config: &oauth2.Config{MTLSEnabled: true, CIBAEnforceSenderConstrainedAccessTokens: true}, grant: oauth2.GrantTypeDeviceCode},
		{name: "ShouldNotBindAnotherGrant", config: &oauth2.Config{MTLSEnabled: true, RFC8628EnforceSenderConstrainedAccessTokens: true, CIBAEnforceSenderConstrainedAccessTokens: true}, grant: oauth2.GrantTypeAuthorizationCode},
		{name: "ShouldNotBindWhenADPoPProofIsPresented", config: &oauth2.Config{MTLSEnabled: true, DPoPEnabled: true, RFC8628EnforceSenderConstrainedAccessTokens: true}, grant: oauth2.GrantTypeDeviceCode, dpop: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := &oauth2.DefaultSession{}
			request := oauth2.NewAccessRequest(session)
			request.Client = &oauth2.DefaultClient{}
			request.GrantTypes = oauth2.Arguments{string(tc.grant)}

			ctx := ctxWithCertificate(t, cert)

			if tc.dpop {
				oauth2.RequestFromContext(ctx).Header.Set(consts.HeaderDPoP, "proof")
			}

			err := (&Handler{Config: tc.config}).BindAccessRequest(ctx, request)

			require.NoError(t, err)

			if tc.expected {
				assert.Equal(t, oauth2.X509CertificateSHA256Thumbprint(cert), session.GetClientCertificateSHA256Thumbprint())
			} else {
				assert.Empty(t, session.GetClientCertificateSHA256Thumbprint())
			}
		})
	}
}

func TestHandlerPopulateBoundTokenEndpointResponseLeavesTokenTypeAlone(t *testing.T) {
	session := &oauth2.DefaultSession{}
	session.SetClientCertificateSHA256Thumbprint("test-x5t")

	request := oauth2.NewAccessRequest(session)
	request.Client = &oauth2.DefaultClient{}

	response := oauth2.NewAccessResponse()
	response.SetTokenType(oauth2.BearerAccessToken)

	require.NoError(t, newTestHandler(true, false).PopulateBoundTokenEndpointResponse(t.Context(), request, response))

	assert.Equal(t, oauth2.BearerAccessToken, response.GetTokenType())
}

func TestHandlerBindAccessRequestWithoutAnHTTPRequest(t *testing.T) {
	t.Run("ShouldNoOpWhenNothingRequiresABinding", func(t *testing.T) {
		session := &oauth2.DefaultSession{}
		request := oauth2.NewAccessRequest(session)
		request.Client = &oauth2.DefaultClient{}

		require.NoError(t, newTestHandler(true, false).BindAccessRequest(t.Context(), request))
		assert.Empty(t, session.GetClientCertificateSHA256Thumbprint())
	})

	t.Run("ShouldErrorWhenTheSessionIsAlreadyBound", func(t *testing.T) {
		session := &oauth2.DefaultSession{}
		session.SetClientCertificateSHA256Thumbprint("an-existing-x5t")

		request := oauth2.NewAccessRequest(session)
		request.Client = &oauth2.DefaultClient{}

		err := newTestHandler(true, false).BindAccessRequest(t.Context(), request)

		assert.ErrorIs(t, err, oauth2.ErrServerError)
	})

	t.Run("ShouldErrorWhenEnforced", func(t *testing.T) {
		request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
		request.Client = &oauth2.DefaultClient{}

		err := newTestHandler(true, true).BindAccessRequest(t.Context(), request)

		assert.ErrorIs(t, err, oauth2.ErrServerError)
	})
}

func TestHandlerRefreshBinding(t *testing.T) {
	testCases := []struct {
		name         string
		public       bool
		strict       bool
		clientStrict bool
		noRotation   bool
		grantType    string
		certificate  bool
		err          error
	}{
		{name: "ShouldRebindConfidentialClientRefreshToThePresentedCertificate", grantType: consts.GrantTypeRefreshToken, certificate: true},
		{name: "ShouldRejectConfidentialClientRefreshWithoutACertificate", grantType: consts.GrantTypeRefreshToken, err: oauth2.ErrInvalidRequest},
		{name: "ShouldRejectPublicClientRefreshWithAnotherCertificate", public: true, grantType: consts.GrantTypeRefreshToken, certificate: true, err: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectConfidentialClientTokenExchangeWithAnotherCertificate", grantType: consts.GrantTypeOAuthTokenExchange, certificate: true, err: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectConfidentialClientRefreshWithAnotherCertificateWhenStrict", strict: true, grantType: consts.GrantTypeRefreshToken, certificate: true, err: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectConfidentialClientRefreshWithAnotherCertificateWhenTheClientIsStrict", clientStrict: true, grantType: consts.GrantTypeRefreshToken, certificate: true, err: oauth2.ErrInvalidGrant},
		{name: "ShouldRebindConfidentialClientRefreshToThePresentedCertificateWithoutRotation", noRotation: true, grantType: consts.GrantTypeRefreshToken, certificate: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			bound := oauth2.X509CertificateSHA256Thumbprint(gen.MustCertificate(gen.CertificateOptions{}))

			session := &oauth2.DefaultSession{}
			session.SetClientCertificateSHA256Thumbprint(bound)

			request := oauth2.NewAccessRequest(session)
			request.Client = &strictRefreshTokenBindingClient{DefaultClient: &oauth2.DefaultClient{Public: tc.public}, strict: tc.clientStrict}
			request.GrantTypes = oauth2.Arguments{tc.grantType}

			var presented *x509.Certificate

			if tc.certificate {
				presented = gen.MustCertificate(gen.CertificateOptions{SerialNumber: 2})
			}

			h := &Handler{Config: &oauth2.Config{MTLSEnabled: true, MTLSStrictRefreshTokenBinding: tc.strict, DisableRefreshTokenRotation: tc.noRotation}}

			err := h.BindAccessRequest(ctxWithCertificate(t, presented), request)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Equal(t, bound, session.GetClientCertificateSHA256Thumbprint())

				return
			}

			require.NoError(t, err)
			assert.Equal(t, oauth2.X509CertificateSHA256Thumbprint(presented), session.GetClientCertificateSHA256Thumbprint())
		})
	}
}

func newTestHandler(enabled, enforce bool) *Handler {
	return &Handler{Config: &oauth2.Config{MTLSEnabled: enabled, MTLSEnforce: enforce}}
}

func ctxWithCertificate(t *testing.T, cert *x509.Certificate) context.Context {
	r := &http.Request{Method: http.MethodPost, Header: http.Header{}}

	if cert != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}

	return context.WithValue(t.Context(), oauth2.RequestContextKey, r)
}

type strictRefreshTokenBindingClient struct {
	*oauth2.DefaultClient

	strict bool
}

func (c *strictRefreshTokenBindingClient) GetMTLSStrictRefreshTokenBinding() bool {
	return c.strict
}

type unboundSession struct {
	oauth2.Session
}
