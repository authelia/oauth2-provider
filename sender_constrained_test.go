// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/internal/issuance"
)

func TestIsSenderConstrainedAccessTokenEnforced(t *testing.T) {
	testCases := []struct {
		name     string
		config   EnforceSenderConstrainedAccessTokensProvider
		client   Client
		expected bool
	}{
		{"ShouldNotEnforceByDefault", &Config{}, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}}, false},
		{"ShouldNotEnforceWithoutConfig", nil, &DefaultClient{}, false},
		{"ShouldEnforceWhenProviderEnforces", &Config{EnforceSenderConstrainedAccessTokens: true}, &DefaultClient{}, true},
		{"ShouldEnforceWhenClientEnforces", &Config{}, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, EnforceSenderConstrainedAccessTokens: true}, true},
		{"ShouldEnforceWhenClientEnforcesWithoutConfig", nil, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, EnforceSenderConstrainedAccessTokens: true}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsSenderConstrainedAccessTokenEnforced(t.Context(), tc.config, tc.client))
		})
	}
}

func TestIsCrossDeviceSenderConstrainedAccessTokenEnforced(t *testing.T) {
	plain := &DefaultRegisteredClient{DefaultClient: &DefaultClient{}}
	device := &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, RFC8628EnforceSenderConstrainedAccessTokens: true}
	ciba := &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, CIBAEnforceSenderConstrainedAccessTokens: true}

	testCases := []struct {
		name     string
		config   CrossDeviceSenderConstrainedAccessTokensProvider
		client   Client
		gt       GrantType
		expected bool
	}{
		{"ShouldNotEnforceTheDeviceGrantByDefault", &Config{}, plain, GrantTypeDeviceCode, false},
		{"ShouldNotEnforceCIBAByDefault", &Config{}, plain, GrantTypeCIBA, false},
		{"ShouldNotEnforceWithoutConfig", nil, &DefaultClient{}, GrantTypeDeviceCode, false},
		{"ShouldEnforceTheDeviceGrantWhenProviderEnforces", &Config{RFC8628EnforceSenderConstrainedAccessTokens: true}, plain, GrantTypeDeviceCode, true},
		{"ShouldNotEnforceCIBAWhenProviderEnforcesTheDeviceGrant", &Config{RFC8628EnforceSenderConstrainedAccessTokens: true}, plain, GrantTypeCIBA, false},
		{"ShouldEnforceCIBAWhenProviderEnforces", &Config{CIBAEnforceSenderConstrainedAccessTokens: true}, plain, GrantTypeCIBA, true},
		{"ShouldNotEnforceTheDeviceGrantWhenProviderEnforcesCIBA", &Config{CIBAEnforceSenderConstrainedAccessTokens: true}, plain, GrantTypeDeviceCode, false},
		{"ShouldEnforceTheDeviceGrantWhenClientEnforces", &Config{}, device, GrantTypeDeviceCode, true},
		{"ShouldNotEnforceCIBAWhenClientEnforcesTheDeviceGrant", &Config{}, device, GrantTypeCIBA, false},
		{"ShouldEnforceCIBAWhenClientEnforces", &Config{}, ciba, GrantTypeCIBA, true},
		{"ShouldEnforceCIBAWhenClientEnforcesWithoutConfig", nil, ciba, GrantTypeCIBA, true},
		{"ShouldNotEnforceAnotherGrant", &Config{RFC8628EnforceSenderConstrainedAccessTokens: true, CIBAEnforceSenderConstrainedAccessTokens: true}, ciba, GrantTypeAuthorizationCode, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsCrossDeviceSenderConstrainedAccessTokenEnforced(t.Context(), tc.config, tc.client, tc.gt))
		})
	}
}

func TestHAIPProfileClient_DPoP(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})
	certificate := X509CertificateSHA256Thumbprint(cert)

	f := &Fosite{Config: &Config{DPoPEnabled: true, MTLSEnabled: true}}

	testCases := []struct {
		name     string
		client   Client
		session  *DefaultSession
		cert     bool
		proof    bool
		internal bool
		err      string
	}{
		{name: "ShouldRefuseACertificateBindingForAHAIPClient", client: newHAIPClient(true), session: &DefaultSession{ClientCertificateThumbprint: certificate}, cert: true, err: "The request requires a DPoP-bound access token, but no DPoP proof was presented to bind it to."},
		{name: "ShouldRefuseACertificateBindingForAHAIPClientInternally", client: newHAIPClient(true), session: &DefaultSession{ClientCertificateThumbprint: certificate}, internal: true, err: "The request requires a DPoP-bound access token, but no DPoP proof was presented to bind it to."},
		{name: "ShouldAcceptADPoPBindingForAHAIPClient", client: newHAIPClient(true), session: &DefaultSession{JWKThumbprint: testHAIPThumbprint}, proof: true},
		{name: "ShouldAcceptADPoPBindingForAHAIPClientInternally", client: newHAIPClient(true), session: &DefaultSession{JWKThumbprint: testHAIPThumbprint}, internal: true},
		{name: "ShouldAcceptADPoPBindingWithAnIncidentalCertificateForAHAIPClient", client: newHAIPClient(true), session: &DefaultSession{JWKThumbprint: testHAIPThumbprint}, cert: true, proof: true},
		{name: "ShouldRefuseABearerRequestForAHAIPClient", client: newHAIPClient(true), session: &DefaultSession{}, err: "The request requires a DPoP-bound access token, but no DPoP proof was presented to bind it to."},
		{name: "ShouldAcceptACertificateBindingForAFAPI2Client", client: newFAPI2Client(), session: &DefaultSession{ClientCertificateThumbprint: certificate}, cert: true},
		{name: "ShouldAcceptACertificateBindingForAFAPI2ClientInternally", client: newFAPI2Client(), session: &DefaultSession{ClientCertificateThumbprint: certificate}, internal: true},
		{name: "ShouldRefuseABearerRequestForAFAPI2Client", client: newFAPI2Client(), session: &DefaultSession{}, err: "The request requires a sender-constrained access token, but neither a DPoP proof nor a mutual-TLS client certificate was presented to bind it to."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			holder := &DPoPProofHolder{}

			if tc.proof {
				holder.Proof = &DPoPProof{Thumbprint: testHAIPThumbprint}
			}

			ctx := context.WithValue(t.Context(), DPoPProofContextKey, holder)

			if tc.internal {
				ctx = issuance.WithInternal(ctx)
			}

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", nil)

			if tc.cert {
				r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			}

			err := f.enforceSenderConstraint(ctx, r, &AccessRequest{Request: Request{Client: tc.client, Session: tc.session}})

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.err)
		})
	}
}
