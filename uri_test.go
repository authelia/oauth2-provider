// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/internal/consts"
)

func TestIsMatchingNativeAppLoopbackURI(t *testing.T) {
	testCases := []struct {
		name            string
		uri, registered string
		expected        bool
	}{
		{
			"ShouldHandleHTTPSRequested",
			"https://127.0.0.1",
			"http://127.0.0.1",
			false,
		},
		{
			"ShouldHandleHTTPSRegistered",
			"http://127.0.0.1",
			"https://127.0.0.1",
			false,
		},
		{
			"ShouldHandleNonLoopbackRequested",
			"http://google.com",
			"http://127.0.0.1",
			false,
		},
		{
			"ShouldHandleNonLoopbackRegistered",
			"http://127.0.0.1",
			"http://google.com",
			false,
		},
		{
			"ShouldHandleDifferentLoopbacks",
			"http://127.0.0.1",
			"http://127.0.0.2",
			false,
		},
		{
			"ShouldHandleDifferentPaths",
			"http://127.0.0.1/1234",
			"http://127.0.0.1/abc",
			false,
		},
		{
			"ShouldHandleDifferentPorts",
			"http://127.0.0.1:1234",
			"http://127.0.0.1",
			true,
		},
		{
			"ShouldHandleLocalhostDifferentPorts",
			"http://localhost:1234/cb",
			"http://localhost/cb",
			true,
		},
		{
			"ShouldHandleLocalhostSubdomain",
			"http://app.localhost:1234/cb",
			"http://app.localhost/cb",
			false,
		},
		{
			"ShouldHandleIPv6DifferentPorts",
			"http://[::1]:1234/cb",
			"http://[::1]/cb",
			true,
		},
		{
			"ShouldHandleEmptyPort",
			"http://127.0.0.1:/cb",
			"http://127.0.0.1:8080/cb",
			true,
		},
		{
			"ShouldHandlePercentEncodedEquivalentPaths",
			"http://127.0.0.1:1234/a b",
			"http://127.0.0.1/a%20b",
			false,
		},
		{
			"ShouldHandleSchemeCase",
			"HTTP://127.0.0.1:1234/cb",
			"http://127.0.0.1/cb",
			true,
		},
		{
			"ShouldHandleAddedUserInfo",
			"http://user@127.0.0.1:1234/cb",
			"http://127.0.0.1/cb",
			false,
		},
		{
			"ShouldHandleDifferentPercentEncodingCase",
			"http://127.0.0.1:1234/%2f",
			"http://127.0.0.1/%2F",
			false,
		},
		{
			"ShouldHandleUnparsableRegistered",
			"http://127.0.0.1:1234/cb",
			"http://127.0.0.1:port/cb",
			false,
		},
		{
			"ShouldHandleDifferentFragments",
			"http://127.0.0.1:1234/cb#a",
			"http://127.0.0.1/cb",
			false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, isMatchingLoopbackURI(MustParseURI(t, tc.uri), tc.uri, tc.registered))
		})
	}
}

func TestValidateRedirectURISecurity(t *testing.T) {
	strict := func(_ context.Context, uri *url.URL) bool { return IsRedirectURISecureStrict(uri) }
	permissive := func(_ context.Context, uri *url.URL) bool { return true }

	testCases := []struct {
		name            string
		uri             string
		public          bool
		applicationType string
		allow           bool
		nilClient       bool
		fapi2           bool
		profile         bool
		checker         func(context.Context, *url.URL) bool
		err             bool
	}{
		{name: "ShouldAllowHTTPSConfidential", uri: "https://client.example.com/cb"},
		{name: "ShouldAllowHTTPSPublic", uri: "https://client.example.com/cb", public: true},
		{name: "ShouldAllowHTTPSLocalhostConfidential", uri: "https://localhost:8443/cb"},
		{name: "ShouldAllowHTTPSConfidentialWeb", uri: "https://client.example.com/cb", applicationType: consts.ApplicationTypeWeb},
		{name: "ShouldAllowCustomSchemeConfidential", uri: "com.example.app:/cb"},
		{name: "ShouldRejectLoopbackConfidential", uri: "http://127.0.0.1:8080/cb", err: true},
		{name: "ShouldRejectLocalhostConfidential", uri: "http://localhost:8080/cb", err: true},
		{name: "ShouldRejectLocalhostConfidentialWeb", uri: "http://localhost/cb", applicationType: consts.ApplicationTypeWeb, err: true},
		{name: "ShouldRejectLocalhostPublicWeb", uri: "http://localhost/cb", public: true, applicationType: consts.ApplicationTypeWeb, err: true},
		{name: "ShouldRejectLocalhostConfidentialNoApplicationType", uri: "http://localhost/cb", applicationType: "unset", err: true},
		{name: "ShouldRejectLoopbackNilClient", uri: "http://127.0.0.1:8080/cb", nilClient: true, err: true},
		{name: "ShouldAllowLoopbackPublic", uri: "http://127.0.0.1:8080/cb", public: true},
		{name: "ShouldAllowLoopbackConfidentialNative", uri: "http://127.0.0.1:8080/cb", applicationType: consts.ApplicationTypeNative},
		{name: "ShouldAllowIPv6LoopbackPublicNative", uri: "http://[::1]:8080/cb", public: true, applicationType: consts.ApplicationTypeNative},
		{name: "ShouldAllowLocalhostConfidentialNative", uri: "http://localhost:8080/cb", applicationType: consts.ApplicationTypeNative},
		{name: "ShouldRejectHTTPConfidential", uri: "http://client.example.com/cb", err: true},
		{name: "ShouldRejectHTTPPublic", uri: "http://client.example.com/cb", public: true, err: true},
		{name: "ShouldRejectHTTPConfidentialNative", uri: "http://client.example.com/cb", applicationType: consts.ApplicationTypeNative, err: true},
		{name: "ShouldRejectHTTPConfidentialWhenPublicClientsAllowed", uri: "http://client.example.com/cb", allow: true, err: true},
		{name: "ShouldAllowHTTPPublicWhenPublicClientsAllowed", uri: "http://client.example.com/cb", public: true, allow: true},
		{name: "ShouldAllowLocalhostPublicWebWhenPublicClientsAllowed", uri: "http://localhost/cb", public: true, applicationType: consts.ApplicationTypeWeb, allow: true},
		{name: "ShouldRejectCustomSchemeWithStrictChecker", uri: "com.example.app:/cb", public: true, checker: strict, err: true},
		{name: "ShouldAllowCustomSchemeWithStrictCheckerWhenPublicClientsAllowed", uri: "com.example.app:/cb", public: true, allow: true, checker: strict},
		{name: "ShouldAllowLocalhostConfidentialWithStrictChecker", uri: "http://localhost/cb", checker: strict},
		{name: "ShouldAllowLocalhostConfidentialWebWithIsRedirectURISecureChecker", uri: "http://localhost/cb", applicationType: consts.ApplicationTypeWeb, checker: IsRedirectURISecure},
		{name: "ShouldAllowHTTPConfidentialWithPermissiveChecker", uri: "http://client.example.com/cb", checker: permissive},
		{name: "ShouldAllowNoRedirectURI"},
		{name: "ShouldRejectHTTPFAPI2ClientWithPermissiveChecker", uri: "http://client.example.com/cb", fapi2: true, checker: permissive, err: true},
		{name: "ShouldRejectHTTPWithPermissiveCheckerOfAFAPI2Server", uri: "http://client.example.com/cb", profile: true, checker: permissive, err: true},
		{name: "ShouldRejectHTTPPublicWhenPublicClientsAllowedOfAFAPI2Server", uri: "http://client.example.com/cb", public: true, allow: true, profile: true, err: true},
		{name: "ShouldAllowHTTPSFAPI2ClientWithPermissiveChecker", uri: "https://client.example.com/cb", fapi2: true, checker: permissive},
		{name: "ShouldAllowLoopbackFAPI2NativeClient", uri: "http://127.0.0.1:8080/cb", fapi2: true, applicationType: consts.ApplicationTypeNative},
		{name: "ShouldAllowIPv6LoopbackFAPI2NativeClient", uri: "http://[::1]:8080/cb", fapi2: true, applicationType: consts.ApplicationTypeNative},
		{name: "ShouldRejectLocalhostFAPI2NativeClient", uri: "http://localhost:8080/cb", fapi2: true, applicationType: consts.ApplicationTypeNative, err: true},
		{name: "ShouldRejectLocalhostSubdomainOfAFAPI2Server", uri: "http://app.localhost:8080/cb", profile: true, applicationType: consts.ApplicationTypeNative, err: true},
		{name: "ShouldRejectANumericIPv4HostOfAFAPI2Server", uri: "http://2130706433:8080/cb", profile: true, applicationType: consts.ApplicationTypeNative, err: true},
		{name: "ShouldRejectLocalhostFAPI2NativeClientWithIsRedirectURISecureChecker", uri: "http://localhost/cb", fapi2: true, applicationType: consts.ApplicationTypeNative, checker: IsRedirectURISecure, err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{RedirectSecureChecker: tc.checker, AllowInsecureRedirectURIForPublicClients: tc.allow, FAPI2SecurityProfile: tc.profile}

			var uri *url.URL

			if tc.uri != "" {
				uri = MustParseURI(t, tc.uri)
			}

			var client Client = &DefaultClient{ID: "client", Public: tc.public}

			switch {
			case tc.nilClient:
				client = nil
			case tc.applicationType == "unset":
				client = &DefaultRegisteredClient{DefaultClient: client.(*DefaultClient)}
			case tc.applicationType != "" || tc.fapi2:
				client = &DefaultRegisteredClient{DefaultClient: client.(*DefaultClient), ApplicationType: tc.applicationType, FAPI2SecurityProfile: tc.fapi2}
			}

			err := ValidateRedirectURISecurity(t.Context(), config, client, uri)

			if tc.err {
				require.ErrorIs(t, err, ErrInvalidRequest)
				assert.Equal(t, "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Redirect URL is using an insecure protocol, http is only allowed for native clients using a loopback redirect URI, for example: http://127.0.0.1:8080/callback.", ErrorToRFC6749Error(err).GetDescription())
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestOriginURIComparisonStrategyCompare(t *testing.T) {
	testCases := []struct {
		name       string
		uri        string
		registered string
		expected   bool
	}{
		{name: "ShouldIgnoreThePortOfABareLoopbackOrigin", uri: "http://127.0.0.1:1024/cb", registered: "http://127.0.0.1", expected: true},
		{name: "ShouldIgnoreThePortOfABareIPv6LoopbackOrigin", uri: "http://[::1]:1024", registered: "http://[::1]", expected: true},
		{name: "ShouldCompareThePortOfABareOrigin", uri: "https://example.com:8443/cb", registered: "https://example.com"},
		{name: "ShouldCompareAPathRegistrationExactly", uri: "http://127.0.0.1:1024/cb", registered: "http://127.0.0.1/cb"},
		{name: "ShouldMatchAPathRegistrationExactly", uri: "https://example.com/cb", registered: "https://example.com/cb", expected: true},
		{name: "ShouldCompareAPathRegistrationWithoutNormalization", uri: "https://example.com/a b", registered: "https://example.com/a%20b"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, OriginURIComparisonStrategy{}.Compare(&uriPair{uri: MustParseURI(t, tc.uri), registeredURI: MustParseURI(t, tc.registered), raw: tc.uri, registeredRaw: tc.registered}))
		})
	}
}

func TestWithoutURIPort(t *testing.T) {
	testCases := []struct {
		name     string
		raw      string
		expected string
	}{
		{name: "ShouldRemoveThePort", raw: "http://127.0.0.1:8080/cb", expected: "http://127.0.0.1/cb"},
		{name: "ShouldRemoveThePortWithoutAPath", raw: "http://127.0.0.1:8080", expected: "http://127.0.0.1"},
		{name: "ShouldRemoveThePortBeforeAQuery", raw: "http://localhost:8080?a=b:1", expected: "http://localhost?a=b:1"},
		{name: "ShouldRemoveAnEmptyPort", raw: "http://127.0.0.1:/cb", expected: "http://127.0.0.1/cb"},
		{name: "ShouldRemoveTheIPv6Port", raw: "http://[::1]:8080/cb", expected: "http://[::1]/cb"},
		{name: "ShouldKeepAnIPv6LiteralWithoutAPort", raw: "http://[::1]/cb", expected: "http://[::1]/cb"},
		{name: "ShouldKeepAURIWithoutAPort", raw: "http://127.0.0.1/cb:8080", expected: "http://127.0.0.1/cb:8080"},
		{name: "ShouldKeepANonNumericPort", raw: "http://127.0.0.1:port/cb", expected: "http://127.0.0.1:port/cb"},
		{name: "ShouldKeepAURIWithoutAnAuthority", raw: "com.example.app:/cb", expected: "com.example.app:/cb"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, withoutURIPort(tc.raw))
		})
	}
}

func TestIsURIStringEqual(t *testing.T) {
	testCases := []struct {
		name     string
		a, b     string
		expected bool
	}{
		{name: "ShouldMatchIdenticalURIs", a: "https://example.com/cb", b: "https://example.com/cb", expected: true},
		{name: "ShouldMatchDifferentSchemeCase", a: "HTTPS://example.com/cb", b: "https://example.com/cb", expected: true},
		{name: "ShouldMatchDifferentCustomSchemeCase", a: "Com.Example.App:/cb", b: "com.example.app:/cb", expected: true},
		{name: "ShouldNotMatchDifferentPathCase", a: "https://example.com/Cb", b: "https://example.com/cb"},
		{name: "ShouldNotMatchDifferentHostCase", a: "https://Example.com/cb", b: "https://example.com/cb"},
		{name: "ShouldNotMatchPercentEncodedEquivalentPaths", a: "https://example.com/a b", b: "https://example.com/a%20b"},
		{name: "ShouldNotMatchDifferentPercentEncodingCase", a: "https://example.com/%2f", b: "https://example.com/%2F"},
		{name: "ShouldNotMatchDifferentSchemes", a: "http://example.com/cb", b: "https://example.com/cb"},
		{name: "ShouldCompareWithoutASchemeExactly", a: "/Cb:x", b: "/cb:x"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, isURIStringEqual(tc.a, tc.b))
		})
	}
}

func MustParseURI(t *testing.T, uri string) *url.URL {
	t.Helper()

	u, err := url.Parse(uri)
	require.NoError(t, err)

	return u
}
