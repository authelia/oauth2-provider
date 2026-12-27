// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestLocalValidator(t *testing.T) {
	const errPrivateOrSymmetricKey = "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks' parameter must not contain private or symmetric key values."

	config := withTestCapabilities(&oauth2.Config{
		ScopeStrategy:         oauth2.ExactScopeStrategy,
		AudienceStrategy:      oauth2.DefaultAudienceStrategy,
		SubjectTypesSupported: []string{consts.SubjectTypePublic, consts.SubjectTypePairwise},
		MTLSEnabled:           true,
		JWTStrategy:           signingAlgValuesStrategy{algs: []string{"RS256", "https://example.com/alg#custom"}},
	})

	validator := NewLocalValidator(config)

	testCases := []struct {
		name     string
		metadata *oauth2.ClientRegistrationMetadata
		expected string
	}{
		{
			name: "ShouldAcceptMinimalWebClient",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				GrantTypes:    []string{"authorization_code"},
				ResponseTypes: []string{"code"},
			},
		},
		{
			name: "ShouldRejectRedirectURIWithFragment",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb#frag"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://example.com/cb#frag' must not contain a fragment component.",
		},
		{
			name: "ShouldRejectRedirectURIWithStateQueryParameter",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb?state=reg"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://example.com/cb?state=reg' must not include the 'state' query parameter as it is defined for use in the authorization response.",
		},
		{
			name: "ShouldRejectRedirectURIWithIssuerQueryParameter",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb", "https://example.com/cb?foo=bar&iss=reg"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://example.com/cb?foo=bar&iss=reg' must not include the 'iss' query parameter as it is defined for use in the authorization response.",
		},
		{
			name: "ShouldRejectNativeRedirectURIWithCodeQueryParameter",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: consts.ApplicationTypeNative,
				RedirectURIs:    []string{"http://127.0.0.1/cb?code=reg"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'http://127.0.0.1/cb?code=reg' must not include the 'code' query parameter as it is defined for use in the authorization response.",
		},
		{
			name: "ShouldAcceptRedirectURIWithBenignQuery",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb?foo=bar&State=x"},
			},
		},
		{
			name: "ShouldRejectRelativeRedirectURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value '/cb' must be an absolute URI.",
		},
		{
			name: "ShouldRejectInsecureRedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"http://example.com/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'http://example.com/cb' must use the 'https' scheme.",
		},
		{
			name: "ShouldRejectLocalhostRedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://localhost:8080/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://localhost:8080/cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldRejectLoopbackIPv4RedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://127.0.0.1:8080/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://127.0.0.1:8080/cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldRejectLoopbackIPv6RedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://[::1]:8080/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://[::1]:8080/cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldRejectNonCanonicalLoopbackIPv4RedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://127.0.0.2:8080/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://127.0.0.2:8080/cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldRejectLocalhostNamesForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://app.LOCALHOST./cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://app.LOCALHOST./cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldRejectShorthandLoopbackIPv4RedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://127.1/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://127.1/cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldRejectHexadecimalLoopbackIPv4RedirectURIForWebApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "web",
				RedirectURIs:    []string{"https://0x7f.0.0.1/cb"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://0x7f.0.0.1/cb' must not target the loopback interface for the 'web' 'application_type'.",
		},
		{
			name: "ShouldAcceptLoopbackRedirectURIForNativeApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "native",
				RedirectURIs:    []string{"http://127.0.0.1:8080/cb"},
				GrantTypes:      []string{"authorization_code"},
				ResponseTypes:   []string{"code"},
			},
		},
		{
			name: "ShouldAcceptReverseDNSPrivateUseSchemeForNativeApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "native",
				RedirectURIs:    []string{"com.example.app:/oauth2redirect/example-provider"},
				GrantTypes:      []string{"authorization_code"},
				ResponseTypes:   []string{"code"},
			},
		},
		{
			name: "ShouldRejectSingleLabelPrivateUseSchemeForNativeApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "native",
				RedirectURIs:    []string{"myapp://cb"},
				GrantTypes:      []string{"authorization_code"},
				ResponseTypes:   []string{"code"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'myapp://cb' must use a private-use URI scheme based on a domain name under the client's control, expressed in reverse order.",
		},
		{
			name: "ShouldRejectJavascriptSchemeForNativeApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "native",
				RedirectURIs:    []string{"javascript:alert(1)"},
				GrantTypes:      []string{"authorization_code"},
				ResponseTypes:   []string{"code"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'javascript:alert(1)' must use a private-use URI scheme based on a domain name under the client's control, expressed in reverse order.",
		},
		{
			name: "ShouldRejectDataSchemeForNativeApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				ApplicationType: "native",
				RedirectURIs:    []string{"data:text/html,<script>alert(1)</script>"},
				GrantTypes:      []string{"authorization_code"},
				ResponseTypes:   []string{"code"},
			},
			expected: "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'data:text/html,<script>alert(1)</script>' must use a private-use URI scheme based on a domain name under the client's control, expressed in reverse order.",
		},
		{
			name: "ShouldRejectBothJWKSAndJWKSURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:   []string{"https://example.com/cb"},
				JSONWebKeysURI: "https://example.com/jwks",
				JSONWebKeys:    &jose.JSONWebKeySet{},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks' and 'jwks_uri' parameters are mutually exclusive.",
		},
		{
			name: "ShouldAcceptAnRSAKeyOfTheMaximumSize",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				JSONWebKeys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: rsaPublicKeyOfSize(jwt.RSAMaximumKeySize)}}},
			},
		},
		{
			name: "ShouldRejectAnRSAKeyOverTheMaximumSize",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				JSONWebKeys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: rsaPublicKeyOfSize(jwt.RSAMaximumKeySize + 1)}}},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks' parameter is invalid: the JSON Web Key is a 16385 bit RSA key but keys of at most 16384 bits are permitted.",
		},
		{
			name: "ShouldRejectASymmetricKey",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				JSONWebKeys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: []byte("0123456789abcdef"), KeyID: "symmetric"}}},
			},
			expected: errPrivateOrSymmetricKey,
		},
		{
			name: "ShouldRejectAPrivateKey",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				JSONWebKeys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &rsa.PrivateKey{PublicKey: *rsaPublicKeyOfSize(2048)}}}},
			},
			expected: errPrivateOrSymmetricKey,
		},
		{
			name: "ShouldRejectAPrivateKeyAfterAPublicKey",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				JSONWebKeys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: rsaPublicKeyOfSize(2048)}, {Key: &rsa.PrivateKey{PublicKey: *rsaPublicKeyOfSize(2048)}}}},
			},
			expected: errPrivateOrSymmetricKey,
		},
		{
			name: "ShouldRejectNoneAuthorizationSignedResponseAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                   []string{"https://example.com/cb"},
				AuthorizationSignedResponseAlg: consts.JSONWebTokenAlgNone,
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'authorization_signed_response_alg' value must not be 'none'.",
		},
		{
			name: "ShouldRejectNoneAccessTokenSignedResponseAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                 []string{"https://example.com/cb"},
				AccessTokenSignedResponseAlg: consts.JSONWebTokenAlgNone,
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'access_token_signed_response_alg' value must not be 'none'.",
		},
		{
			name: "ShouldRejectNoneIntrospectionSignedResponseAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                   []string{"https://example.com/cb"},
				IntrospectionSignedResponseAlg: consts.JSONWebTokenAlgNone,
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'introspection_signed_response_alg' value must not be 'none'.",
		},
		{
			name: "ShouldAcceptNoneAuthorizationEncryptedResponseAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                      []string{"https://example.com/cb"},
				AuthorizationEncryptedResponseAlg: consts.JSONWebTokenAlgNone,
			},
		},
		{
			name: "ShouldRejectAnIntrospectionSignedResponseAlgWithWhitespace",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                   []string{"https://example.com/cb"},
				IntrospectionSignedResponseAlg: "RS 256",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'introspection_signed_response_alg' value 'RS 256' must be a non-empty token.",
		},
		{
			name: "ShouldRejectAnAlgWithANullCharacter",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:             []string{"https://example.com/cb"},
				IDTokenSignedResponseAlg: "RS256\x00",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'id_token_signed_response_alg' value 'RS256\x00' must be a non-empty token.",
		},
		{
			name: "ShouldRejectAnAlgWithADeleteCharacter",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:             []string{"https://example.com/cb"},
				IDTokenSignedResponseAlg: "RS256\x7f",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'id_token_signed_response_alg' value 'RS256\x7f' must be a non-empty token.",
		},
		{
			name: "ShouldRejectAnAlgWithANonASCIICharacter",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:             []string{"https://example.com/cb"},
				IDTokenSignedResponseAlg: "RS256é",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'id_token_signed_response_alg' value 'RS256é' must be a non-empty token.",
		},
		{
			name: "ShouldAcceptAnAlgInURIForm",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:             []string{"https://example.com/cb"},
				IDTokenSignedResponseAlg: "https://example.com/alg#custom",
			},
		},
		{
			name: "ShouldRejectCodeResponseTypeWithoutAuthorizationCodeGrant",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				GrantTypes:    []string{"client_credentials"},
				ResponseTypes: []string{"code"},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'code' response type requires the 'authorization_code' grant type to be present in 'grant_types'.",
		},
		{
			name: "ShouldRejectUnknownApplicationType",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:    []string{"https://example.com/cb"},
				ApplicationType: "desktop",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'application_type' value 'desktop' is not a recognized application type.",
		},
		{
			name: "ShouldAcceptDefaultMaxAgeOfZero",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				DefaultMaxAge: new(int64(0)),
			},
		},
		{
			name: "ShouldRejectNegativeDefaultMaxAge",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				DefaultMaxAge: new(int64(-1)),
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'default_max_age' value '-1' must be a non-negative integer.",
		},
		{
			name: "ShouldRejectUnknownSubjectType",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				SubjectType:  "sectoral",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'subject_type' value 'sectoral' is not a recognized subject type.",
		},
		{
			name: "ShouldRejectPairwiseWithMultipleRedirectURIHostsAndNoSectorIdentifierURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://a.example.com/cb", "https://b.example.com/cb"},
				SubjectType:  consts.SubjectTypePairwise,
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'subject_type' value 'pairwise' requires a 'sector_identifier_uri' when the 'redirect_uris' values name more than one host.",
		},
		{
			name: "ShouldAcceptPairwiseWithMultipleRedirectURIHostsAndSectorIdentifierURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:        []string{"https://e.example.com/cb", "https://f.example.com/cb"},
				SubjectType:         consts.SubjectTypePairwise,
				SectorIdentifierURI: pairwiseSectorIdentifierURI,
			},
		},
		{
			name: "ShouldAcceptPairwiseWithOneRedirectURIHost",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb", "https://EXAMPLE.com:8443/other"},
				SubjectType:  consts.SubjectTypePairwise,
			},
		},
		{
			name: "ShouldRejectPairwiseWithHostlessRedirectURIAndNoSectorIdentifierURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:    []string{pairwiseHostlessRedirectURI},
				ApplicationType: consts.ApplicationTypeNative,
				SubjectType:     consts.SubjectTypePairwise,
			},
			expected: pairwiseHostlessExpected,
		},
		{
			name: "ShouldRejectPairwiseWithMixedHostlessRedirectURIAndNoSectorIdentifierURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:    []string{"https://g.example.com/cb", pairwiseHostlessRedirectURI},
				ApplicationType: consts.ApplicationTypeNative,
				SubjectType:     consts.SubjectTypePairwise,
			},
			expected: pairwiseHostlessExpected,
		},
		{
			name: "ShouldAcceptPairwiseWithHostlessRedirectURIAndSectorIdentifierURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:        []string{pairwiseHostlessRedirectURI},
				ApplicationType:     consts.ApplicationTypeNative,
				SubjectType:         consts.SubjectTypePairwise,
				SectorIdentifierURI: pairwiseSectorIdentifierURI,
			},
		},
		{
			name: "ShouldAcceptPublicWithMultipleRedirectURIHosts",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://c.example.com/cb", "https://d.example.com/cb"},
				SubjectType:  consts.SubjectTypePublic,
			},
		},
		{
			name: "ShouldRejectNoneIDTokenSignedResponseAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:             []string{"https://example.com/cb"},
				IDTokenSignedResponseAlg: "none",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'id_token_signed_response_alg' value must not be 'none'.",
		},
		{
			name: "ShouldRejectNoneUserinfoSignedResponseAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:              []string{"https://example.com/cb"},
				UserinfoSignedResponseAlg: "none",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'userinfo_signed_response_alg' value 'none' is not supported by this authorization server.",
		},
		{
			name: "ShouldRejectNoneTokenEndpointAuthSigningAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                []string{"https://example.com/cb"},
				TokenEndpointAuthSigningAlg: "none",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'token_endpoint_auth_signing_alg' value must not be 'none'.",
		},
		{
			name: "ShouldRejectNoneIntrospectionEndpointAuthSigningAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                        []string{"https://example.com/cb"},
				IntrospectionEndpointAuthSigningAlg: "none",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'introspection_endpoint_auth_signing_alg' value must not be 'none'.",
		},
		{
			name: "ShouldRejectNoneRevocationEndpointAuthSigningAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                     []string{"https://example.com/cb"},
				RevocationEndpointAuthSigningAlg: "none",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'revocation_endpoint_auth_signing_alg' value must not be 'none'.",
		},
		{
			name: "ShouldAcceptNoneRequestObjectSigningAlg",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:            []string{"https://example.com/cb"},
				RequestObjectSigningAlg: "none",
			},
		},
		{
			name: "ShouldRejectImplicitResponseTypeWithoutImplicitGrant",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				GrantTypes:    []string{"authorization_code"},
				ResponseTypes: []string{"token"},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. A 'token' or 'id_token' response type requires the 'implicit' grant type to be present in 'grant_types'.",
		},
		{
			name: "ShouldRejectAuthorizationCodeGrantWithoutRedirectURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:    []string{"authorization_code"},
				ResponseTypes: []string{"code"},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'authorization_code' grant type requires at least one 'redirect_uris' value.",
		},
		{
			name: "ShouldRejectWhitespaceInAlgorithmValue",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:                []string{"https://example.com/cb"},
				IDTokenEncryptedResponseAlg: "RSA OAEP",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'id_token_encrypted_response_alg' value 'RSA OAEP' must be a non-empty token.",
		},
		{
			name: "ShouldAcceptValidScope",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				Scope:        "profile openid read:things",
			},
		},
		{
			name: "ShouldRejectScopeWithIllegalCharacter",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
				Scope:        "profile \"quoted\"",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'scope' value ''quoted'' contains characters that are not permitted in a scope token.",
		},
		{
			name: "ShouldAcceptTLSClientAuthWithExactlyOneSubject",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "tls_client_auth",
				TLSClientAuthSubjectDN:  "CN=client,O=Example",
			},
		},
		{
			name: "ShouldAcceptTLSClientAuthOnANonTokenEndpoint",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:                      []string{"client_credentials"},
				IntrospectionEndpointAuthMethod: "tls_client_auth",
				TLSClientAuthSANDNS:             "client.example.com",
			},
		},
		{
			name: "ShouldRejectTLSClientAuthWithNoSubject",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "tls_client_auth",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'tls_client_auth' authentication method requires exactly one of the 'tls_client_auth_subject_dn', 'tls_client_auth_san_dns', 'tls_client_auth_san_uri', 'tls_client_auth_san_ip', or 'tls_client_auth_san_email' values but 0 were registered.",
		},
		{
			name: "ShouldRejectTLSClientAuthWithMultipleSubjects",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "tls_client_auth",
				TLSClientAuthSubjectDN:  "CN=client,O=Example",
				TLSClientAuthSANEmail:   "client@example.com",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'tls_client_auth' authentication method requires exactly one of the 'tls_client_auth_subject_dn', 'tls_client_auth_san_dns', 'tls_client_auth_san_uri', 'tls_client_auth_san_ip', or 'tls_client_auth_san_email' values but 2 were registered.",
		},
		{
			name: "ShouldRejectSubjectWithoutTLSClientAuth",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "client_secret_basic",
				TLSClientAuthSANDNS:     "client.example.com",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'tls_client_auth_san_dns' value is only permitted when an endpoint authentication method is 'tls_client_auth'.",
		},
		{
			name: "ShouldRejectTLSClientAuthWithMalformedSANIP",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "tls_client_auth",
				TLSClientAuthSANIP:      "not-an-ip",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'tls_client_auth_san_ip' value 'not-an-ip' must be a valid IP address.",
		},
		{
			name: "ShouldAcceptSelfSignedTLSClientAuthWithJSONWebKeysURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "self_signed_tls_client_auth",
				JSONWebKeysURI:          "https://example.com/jwks.json",
			},
		},
		{
			name: "ShouldRejectSelfSignedTLSClientAuthWithoutJSONWebKeys",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "self_signed_tls_client_auth",
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'self_signed_tls_client_auth' authentication method requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name: "ShouldRejectSelfSignedTLSClientAuthWithAnEmptyJSONWebKeys",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes:              []string{"client_credentials"},
				TokenEndpointAuthMethod: "self_signed_tls_client_auth",
				JSONWebKeys:             &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'self_signed_tls_client_auth' authentication method requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name:     "ShouldRejectOmittedGrantTypesWithoutRedirectURI",
			metadata: &oauth2.ClientRegistrationMetadata{},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'authorization_code' grant type, which applies by default when 'grant_types' is omitted, requires at least one 'redirect_uris' value.",
		},
		{
			name: "ShouldAcceptOmittedGrantTypesWithRedirectURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/cb"},
			},
		},
		{
			name: "ShouldAcceptExplicitNonRedirectingGrantWithoutRedirectURI",
			metadata: &oauth2.ClientRegistrationMetadata{
				GrantTypes: []string{"client_credentials"},
			},
		},
		{
			name: "ShouldRejectImplicitResponseTypeWithOmittedGrantTypes",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				ResponseTypes: []string{"id_token"},
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. A 'token' or 'id_token' response type requires the 'implicit' grant type to be present in 'grant_types'.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.ValidateClientRegistrationMetadata(t.Context(), nil, tc.metadata)

			if tc.expected == "" {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
		})
	}
}

func TestLocalValidatorURIs(t *testing.T) {
	validator := NewLocalValidator(withTestCapabilities(&oauth2.Config{
		ScopeStrategy:    oauth2.ExactScopeStrategy,
		AudienceStrategy: oauth2.DefaultAudienceStrategy,
	}))

	base := func() *oauth2.ClientRegistrationMetadata {
		return &oauth2.ClientRegistrationMetadata{
			RedirectURIs:  []string{"https://example.com/cb"},
			GrantTypes:    []string{"authorization_code"},
			ResponseTypes: []string{"code"},
		}
	}

	testCases := []struct {
		name     string
		mutate   func(m *oauth2.ClientRegistrationMetadata)
		expected string
	}{
		{
			name:   "ShouldAcceptSecureJSONWebKeysURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.JSONWebKeysURI = "https://example.com/jwks.json" },
		},
		{
			name: "ShouldRejectInsecureJSONWebKeysURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.JSONWebKeysURI = "http://169.254.169.254/latest/meta-data/"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks_uri' value 'http://169.254.169.254/latest/meta-data/' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectRelativeJSONWebKeysURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.JSONWebKeysURI = "/jwks.json" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks_uri' value '/jwks.json' must be an absolute URI.",
		},
		{
			name:     "ShouldRejectJSONWebKeysURIWithFragment",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.JSONWebKeysURI = "https://example.com/jwks.json#k" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks_uri' value 'https://example.com/jwks.json#k' must not contain a fragment component.",
		},
		{
			name: "ShouldAcceptRequestURIsWithFragment",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.RequestURIs = []string{"https://example.com/ro.jwt#GlDnXvbWJBI4hM7mKJRZ9bqUp3UDDm0n8xwOSyMeXyU"}
			},
		},
		{
			name:   "ShouldAcceptSecureRequestURIs",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.RequestURIs = []string{"https://example.com/ro.jwt"} },
		},
		{
			name:     "ShouldRejectInsecureRequestURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.RequestURIs = []string{"http://127.0.0.1:6379/"} },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'request_uris' value 'http://127.0.0.1:6379/' must use the 'https' scheme.",
		},
		{
			name:   "ShouldAcceptSecureBackChannelLogoutURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.BackChannelLogoutURI = "https://example.com/logout" },
		},
		{
			name:     "ShouldRejectInsecureBackChannelLogoutURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.BackChannelLogoutURI = "http://169.254.169.254/" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'backchannel_logout_uri' value 'http://169.254.169.254/' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectBackChannelLogoutURIWithFragment",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.BackChannelLogoutURI = "https://example.com/logout#f" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'backchannel_logout_uri' value 'https://example.com/logout#f' must not contain a fragment component.",
		},
		{
			name:   "ShouldAcceptFrontChannelLogoutURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "https://example.com/logout" },
		},
		{
			name: "ShouldAcceptFrontChannelLogoutURIWithQuery",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.FrontChannelLogoutURI = "https://example.com/logout?tenant=a&b=c"
			},
		},
		{
			name:   "ShouldAcceptFrontChannelLogoutURIWithExplicitDefaultPort",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "https://EXAMPLE.com:443/logout" },
		},
		{
			name: "ShouldAcceptFrontChannelLogoutURIMatchingAnyRedirectURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.RedirectURIs = []string{"https://example.com/cb", "https://app.example.com:8443/cb"}
				m.FrontChannelLogoutURI = "https://app.example.com:8443/logout"
			},
		},
		{
			name:     "ShouldRejectInsecureFrontChannelLogoutURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "http://example.com/logout" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'http://example.com/logout' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectJavascriptFrontChannelLogoutURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "javascript:alert(1)" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'javascript:alert(1)' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectRelativeFrontChannelLogoutURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "/logout" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value '/logout' must be an absolute URI.",
		},
		{
			name:     "ShouldRejectHostlessFrontChannelLogoutURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "https:/logout" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https:/logout' must include a host component.",
		},
		{
			name:     "ShouldRejectFrontChannelLogoutURIWithFragment",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "https://example.com/logout#f" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com/logout#f' must not contain a fragment component.",
		},
		{
			name:     "ShouldRejectFrontChannelLogoutURIWithEmptyFragment",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.FrontChannelLogoutURI = "https://example.com/logout#" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com/logout#' must not contain a fragment component.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithSessionIDParameterHiddenBySemicolon",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.FrontChannelLogoutURI = "https://example.com/logout?sid=old;tenant=a"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com/logout?sid=old;tenant=a' must have an application/x-www-form-urlencoded query component.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithIssuerParameter",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.FrontChannelLogoutURI = "https://example.com/logout?iss=a"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com/logout?iss=a' must not include the 'iss' or 'sid' query parameter as they are added by the authorization server.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithSessionIDParameter",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.FrontChannelLogoutURI = "https://example.com/logout?a=b&sid=c"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com/logout?a=b&sid=c' must not include the 'iss' or 'sid' query parameter as they are added by the authorization server.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithDifferentHost",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.FrontChannelLogoutURI = "https://other.example.com/logout"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://other.example.com/logout' must have the same scheme, host, and port as one of the 'redirect_uris' values.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithDifferentPort",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.FrontChannelLogoutURI = "https://example.com:8443/logout"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com:8443/logout' must have the same scheme, host, and port as one of the 'redirect_uris' values.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithDifferentScheme",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.ApplicationType = "native"
				m.RedirectURIs = []string{"http://127.0.0.1/cb"}
				m.FrontChannelLogoutURI = "https://127.0.0.1/logout"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://127.0.0.1/logout' must have the same scheme, host, and port as one of the 'redirect_uris' values.",
		},
		{
			name: "ShouldRejectFrontChannelLogoutURIWithoutRedirectURIs",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.RedirectURIs = nil
				m.GrantTypes = []string{"client_credentials"}
				m.ResponseTypes = nil
				m.FrontChannelLogoutURI = "https://example.com/logout"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'frontchannel_logout_uri' value 'https://example.com/logout' must have the same scheme, host, and port as one of the 'redirect_uris' values.",
		},
		{
			name:   "ShouldAcceptSecureSectorIdentifierURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.SectorIdentifierURI = "https://example.com/sector.json" },
		},
		{
			name: "ShouldRejectInsecureSectorIdentifierURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.SectorIdentifierURI = "http://127.0.0.1:8080/sector.json"
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value 'http://127.0.0.1:8080/sector.json' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectHostlessSectorIdentifierURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.SectorIdentifierURI = "https:/sector.json" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value 'https:/sector.json' must include a host component.",
		},
		{
			name:   "ShouldAcceptSecureInitiateLoginURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) { m.InitiateLoginURI = "https://example.com/login" },
		},
		{
			name:     "ShouldRejectInsecureInitiateLoginURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.InitiateLoginURI = "http://example.com/login" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'initiate_login_uri' value 'http://example.com/login' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectInitiateLoginURIWithFragment",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.InitiateLoginURI = "https://example.com/login#f" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'initiate_login_uri' value 'https://example.com/login#f' must not contain a fragment component.",
		},
		{
			name:     "ShouldRejectRelativePostLogoutRedirectURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.PostLogoutRedirectURIs = []string{"/after-logout"} },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value '/after-logout' must be an absolute URI.",
		},
		{
			name: "ShouldRejectPostLogoutRedirectURIWithFragment",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.PostLogoutRedirectURIs = []string{"https://example.com/o#f"}
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'https://example.com/o#f' must not contain a fragment component.",
		},
		{
			name: "ShouldAcceptPrivateUseSchemePostLogoutRedirectURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.ApplicationType = "native"
				m.PostLogoutRedirectURIs = []string{"com.example.app:/done"}
			},
		},
		{
			name: "ShouldAcceptLoopbackPostLogoutRedirectURIForNative",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.ApplicationType = "native"
				m.PostLogoutRedirectURIs = []string{"http://127.0.0.1:8080/done"}
			},
		},
		{
			name: "ShouldAcceptSecurePostLogoutRedirectURI",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.PostLogoutRedirectURIs = []string{"https://example.com/done"}
			},
		},
		{
			name: "ShouldRejectPrivateUseSchemePostLogoutRedirectURIForWeb",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.PostLogoutRedirectURIs = []string{"com.example.app:/done"}
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'com.example.app:/done' must use the 'https' scheme.",
		},
		{
			name: "ShouldRejectInsecurePostLogoutRedirectURIForWeb",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.PostLogoutRedirectURIs = []string{"http://example.com/done"}
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'http://example.com/done' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectJavaScriptPostLogoutRedirectURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.PostLogoutRedirectURIs = []string{"javascript:alert(1)"} },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'javascript:alert(1)' must use the 'https' scheme.",
		},
		{
			name:     "ShouldRejectDataPostLogoutRedirectURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.PostLogoutRedirectURIs = []string{"data:text/html,x"} },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'data:text/html,x' must use the 'https' scheme.",
		},
		{
			name: "ShouldRejectJavaScriptPostLogoutRedirectURIForNative",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.ApplicationType = "native"
				m.PostLogoutRedirectURIs = []string{"javascript:alert(1)"}
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'javascript:alert(1)' must use a private-use URI scheme based on a domain name under the client's control, expressed in reverse order.",
		},
		{
			name: "ShouldRejectVBScriptPostLogoutRedirectURIForNative",
			mutate: func(m *oauth2.ClientRegistrationMetadata) {
				m.ApplicationType = "native"
				m.PostLogoutRedirectURIs = []string{"vbscript:msgbox(1)"}
			},
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' value 'vbscript:msgbox(1)' must use a private-use URI scheme based on a domain name under the client's control, expressed in reverse order.",
		},
		{
			name:     "ShouldRejectHostlessJSONWebKeysURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.JSONWebKeysURI = "https:" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks_uri' value 'https:' must include a host component.",
		},
		{
			name:     "ShouldRejectOpaqueJSONWebKeysURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.JSONWebKeysURI = "https:example.com/jwks.json" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks_uri' value 'https:example.com/jwks.json' must include a host component.",
		},
		{
			name:     "ShouldRejectSingleSlashJSONWebKeysURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.JSONWebKeysURI = "https:/jwks.json" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'jwks_uri' value 'https:/jwks.json' must include a host component.",
		},
		{
			name:     "ShouldRejectHostlessBackChannelLogoutURI",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.BackChannelLogoutURI = "https:/logout" },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'backchannel_logout_uri' value 'https:/logout' must include a host component.",
		},
		{
			name:     "ShouldRejectEmptyRequestURIMember",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.RequestURIs = []string{"https://example.com/ro.jwt", ""} },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'request_uris' values must not contain an empty value.",
		},
		{
			name:     "ShouldRejectEmptyPostLogoutRedirectURIMember",
			mutate:   func(m *oauth2.ClientRegistrationMetadata) { m.PostLogoutRedirectURIs = []string{""} },
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'post_logout_redirect_uris' values must not contain an empty value.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata := base()
			tc.mutate(metadata)

			err := validator.ValidateClientRegistrationMetadata(t.Context(), nil, metadata)

			if tc.expected == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
		})
	}
}

func TestLocalValidatorGrantTypePolicy(t *testing.T) {
	base := func(grantTypes, responseTypes []string) *oauth2.ClientRegistrationMetadata {
		return &oauth2.ClientRegistrationMetadata{
			RedirectURIs:  []string{"https://example.com/cb"},
			GrantTypes:    grantTypes,
			ResponseTypes: responseTypes,
		}
	}

	testCases := []struct {
		name      string
		permitted []string
		metadata  *oauth2.ClientRegistrationMetadata
		expected  string
	}{
		{
			name:     "ShouldPermitAnyGrantWhenUnset",
			metadata: base([]string{"client_credentials"}, nil),
		},
		{
			name:     "ShouldPermitResourceOwnerPasswordWhenUnset",
			metadata: base([]string{"password"}, nil),
		},
		{
			name:      "ShouldRejectClientCredentialsWhenNotPermitted",
			permitted: []string{"authorization_code", "refresh_token"},
			metadata:  base([]string{"client_credentials"}, nil),
			expected:  "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'client_credentials' is not permitted for registration.",
		},
		{
			name:      "ShouldRejectResourceOwnerPasswordWhenNotPermitted",
			permitted: []string{"authorization_code"},
			metadata:  base([]string{"password"}, nil),
			expected:  "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'password' is not permitted for registration.",
		},
		{
			name:      "ShouldRejectTokenExchangeWhenNotPermitted",
			permitted: []string{"authorization_code"},
			metadata:  base([]string{"urn:ietf:params:oauth:grant-type:token-exchange"}, nil),
			expected:  "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'urn:ietf:params:oauth:grant-type:token-exchange' is not permitted for registration.",
		},
		{
			name:      "ShouldAcceptWhatTheDeploymentPermits",
			permitted: []string{"authorization_code", "client_credentials"},
			metadata:  base([]string{"client_credentials"}, nil),
		},
		{
			name:     "ShouldRejectDeviceCodeWhenUnset",
			metadata: base([]string{"urn:ietf:params:oauth:grant-type:device_code"}, nil),
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'urn:ietf:params:oauth:grant-type:device_code' is not permitted for registration.",
		},
		{
			name:     "ShouldRejectDeviceCodeAlongsideAPermittedGrantWhenUnset",
			metadata: base([]string{"authorization_code", "urn:ietf:params:oauth:grant-type:device_code"}, []string{"code"}),
			expected: "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'urn:ietf:params:oauth:grant-type:device_code' is not permitted for registration.",
		},
		{
			name:      "ShouldRejectDeviceCodeWhenNotPermitted",
			permitted: []string{"authorization_code"},
			metadata:  base([]string{"urn:ietf:params:oauth:grant-type:device_code"}, nil),
			expected:  "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'urn:ietf:params:oauth:grant-type:device_code' is not permitted for registration.",
		},
		{
			name:      "ShouldAcceptDeviceCodeWhenPermitted",
			permitted: []string{"urn:ietf:params:oauth:grant-type:device_code"},
			metadata:  base([]string{"urn:ietf:params:oauth:grant-type:device_code"}, nil),
		},
		{
			name:      "ShouldRejectWhatTheDeploymentDoesNotPermit",
			permitted: []string{"authorization_code"},
			metadata:  base([]string{"authorization_code", "refresh_token"}, []string{"code"}),
			expected:  "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'grant_types' value 'refresh_token' is not permitted for registration.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := withTestCapabilities(&oauth2.Config{
				ScopeStrategy:                       oauth2.ExactScopeStrategy,
				AudienceStrategy:                    oauth2.DefaultAudienceStrategy,
				RFC7591ClientRegistrationGrantTypes: tc.permitted,
			})

			assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(NewLocalMetadataDocumentValidator(config).ValidateClientRegistrationMetadata(t.Context(), nil, tc.metadata)))

			err := NewLocalValidator(config).ValidateClientRegistrationMetadata(t.Context(), nil, tc.metadata)

			if tc.expected == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
		})
	}
}

func TestLocalValidatorNativeImplicitGrant(t *testing.T) {
	native := func(grantTypes, responseTypes []string) *oauth2.ClientRegistrationMetadata {
		return &oauth2.ClientRegistrationMetadata{
			ApplicationType: "native",
			RedirectURIs:    []string{"com.example.app:/cb"},
			GrantTypes:      grantTypes,
			ResponseTypes:   responseTypes,
		}
	}

	rejected := "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'implicit' grant type is not permitted for a client with the 'native' 'application_type'."

	testCases := []struct {
		name     string
		allow    bool
		metadata *oauth2.ClientRegistrationMetadata
		expected string
	}{
		{
			name:     "ShouldAcceptTheAuthorizationCodeGrant",
			metadata: native([]string{"authorization_code"}, []string{"code"}),
		},
		{
			name:     "ShouldAcceptTheDefaultGrant",
			metadata: native(nil, nil),
		},
		{
			name:     "ShouldRejectTheImplicitGrant",
			metadata: native([]string{"implicit"}, []string{"id_token"}),
			expected: rejected,
		},
		{
			name:     "ShouldRejectAHybridFlow",
			metadata: native([]string{"authorization_code", "implicit"}, []string{"code id_token"}),
			expected: rejected,
		},
		{
			name:     "ShouldAcceptTheImplicitGrantWhenAllowed",
			allow:    true,
			metadata: native([]string{"implicit"}, []string{"id_token"}),
		},
		{
			name: "ShouldAcceptTheImplicitGrantForAWebClient",
			metadata: &oauth2.ClientRegistrationMetadata{
				RedirectURIs:  []string{"https://example.com/cb"},
				GrantTypes:    []string{"implicit"},
				ResponseTypes: []string{"id_token"},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := NewLocalValidator(withTestCapabilities(&oauth2.Config{
				ScopeStrategy:                   oauth2.ExactScopeStrategy,
				AudienceStrategy:                oauth2.DefaultAudienceStrategy,
				RFC7591AllowNativeImplicitGrant: tc.allow,
			}))

			err := validator.ValidateClientRegistrationMetadata(t.Context(), nil, tc.metadata)

			if tc.expected == "" {
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
		})
	}
}

func TestLocalValidatorAuthorizationGrantProfiles(t *testing.T) {
	const hint = "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'urn:ietf:params:oauth:grant-profile:id-jag' authorization grant profile requires the 'urn:ietf:params:oauth:grant-type:token-exchange' and 'urn:ietf:params:oauth:grant-type:jwt-bearer' grant types to be present in 'grant_types'."

	testCases := []struct {
		name       string
		grantTypes []string
		profiles   []string
		err        string
	}{
		{name: "ShouldAcceptWithoutProfiles", grantTypes: []string{consts.GrantTypeClientCredentials}},
		{name: "ShouldAcceptIDJAGWithBothGrantTypes", grantTypes: []string{consts.GrantTypeOAuthTokenExchange, consts.GrantTypeOAuthJWTBearer}, profiles: []string{consts.GrantProfileIDJAG}},
		{name: "ShouldRejectIDJAGWithoutJWTBearer", grantTypes: []string{consts.GrantTypeOAuthTokenExchange}, profiles: []string{consts.GrantProfileIDJAG}, err: hint},
		{name: "ShouldRejectIDJAGWithoutTokenExchange", grantTypes: []string{consts.GrantTypeOAuthJWTBearer}, profiles: []string{consts.GrantProfileIDJAG}, err: hint},
		{name: "ShouldAcceptUnknownProfile", grantTypes: []string{consts.GrantTypeClientCredentials}, profiles: []string{"urn:example:profile"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAuthorizationGrantProfiles(&oauth2.ClientRegistrationMetadata{GrantTypes: tc.grantTypes, AuthorizationGrantProfilesSupported: tc.profiles})

			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
		})
	}
}

func TestLocalValidatorPublicClientAlgorithms(t *testing.T) {
	const none = consts.ClientAuthMethodNone

	testCases := []struct {
		name     string
		metadata oauth2.ClientRegistrationMetadata
		field    string
		value    string
	}{
		{name: "ShouldAcceptAsymmetricAlgorithms", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IDTokenSignedResponseAlg: "RS256", IDTokenEncryptedResponseAlg: "RSA-OAEP-256"}},
		{name: "ShouldAcceptSymmetricAlgorithmsForAConfidentialClient", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: consts.ClientAuthMethodClientSecretBasic, IDTokenSignedResponseAlg: "HS256", IDTokenEncryptedResponseAlg: "A128KW"}},
		{name: "ShouldAcceptSymmetricAlgorithmsWithoutAnAuthMethod", metadata: oauth2.ClientRegistrationMetadata{IDTokenSignedResponseAlg: "HS256"}},
		{name: "ShouldRejectIDTokenSigning", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IDTokenSignedResponseAlg: "HS256"}, field: "id_token_signed_response_alg", value: "HS256"},
		{name: "ShouldRejectUserinfoSigning", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, UserinfoSignedResponseAlg: "HS384"}, field: "userinfo_signed_response_alg", value: "HS384"},
		{name: "ShouldRejectRequestObjectSigning", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, RequestObjectSigningAlg: "HS512"}, field: "request_object_signing_alg", value: "HS512"},
		{name: "ShouldRejectAuthorizationSigning", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, AuthorizationSignedResponseAlg: "HS256"}, field: "authorization_signed_response_alg", value: "HS256"},
		{name: "ShouldRejectIntrospectionSigning", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IntrospectionSignedResponseAlg: "HS256"}, field: "introspection_signed_response_alg", value: "HS256"},
		{name: "ShouldRejectAccessTokenSigning", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, AccessTokenSignedResponseAlg: "HS256"}, field: "access_token_signed_response_alg", value: "HS256"},
		{name: "ShouldRejectIDTokenKeyWrap", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IDTokenEncryptedResponseAlg: "A128KW"}, field: "id_token_encrypted_response_alg", value: "A128KW"},
		{name: "ShouldRejectUserinfoDirect", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, UserinfoEncryptedResponseAlg: "dir"}, field: "userinfo_encrypted_response_alg", value: "dir"},
		{name: "ShouldRejectRequestObjectPasswordBased", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, RequestObjectEncryptionAlg: "PBES2-HS256+A128KW"}, field: "request_object_encryption_alg", value: "PBES2-HS256+A128KW"},
		{name: "ShouldRejectAuthorizationEncryption", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, AuthorizationEncryptedResponseAlg: "A256GCMKW"}, field: "authorization_encrypted_response_alg", value: "A256GCMKW"},
		{name: "ShouldRejectIntrospectionEncryption", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IntrospectionEncryptedResponseAlg: "A128KW"}, field: "introspection_encrypted_response_alg", value: "A128KW"},
		{name: "ShouldRejectAccessTokenEncryption", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, AccessTokenEncryptedResponseAlg: "A128KW"}, field: "access_token_encrypted_response_alg", value: "A128KW"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAlgorithms(&tc.metadata)

			if tc.field == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The value of one of the client metadata fields is invalid and the server has rejected this request. The '"+tc.field+"' value '"+tc.value+"' is a symmetric algorithm which a client with the 'token_endpoint_auth_method' value 'none' must not use.")
		})
	}
}

func TestLocalValidatorAuthMethodCredentials(t *testing.T) {
	const (
		private = consts.ClientAuthMethodPrivateKeyJWT
		secret  = consts.ClientAuthMethodClientSecretJWT
		jwksURI = "https://client.example.com/jwks.json"
		prefix  = "The value of one of the client metadata fields is invalid and the server has rejected this request. "
	)

	const (
		basic = consts.ClientAuthMethodClientSecretBasic
		post  = consts.ClientAuthMethodClientSecretPost
		none  = consts.ClientAuthMethodNone
	)

	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	ed, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keys := func(keys ...jose.JSONWebKey) *jose.JSONWebKeySet {
		return &jose.JSONWebKeySet{Keys: keys}
	}

	rsaKey := jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048)}
	ecKey := jose.JSONWebKey{Key: &ec256.PublicKey}
	edKey := jose.JSONWebKey{Key: ed}

	mldsaPrivateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	mldsaKey := jose.JSONWebKey{Key: mldsaPrivateKey.PublicKey(), Algorithm: "ML-DSA-44"}

	testCases := []struct {
		name     string
		metadata oauth2.ClientRegistrationMetadata
		expected string
	}{
		{name: "ShouldAcceptNoneWithoutAnotherMethod", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none}},
		{name: "ShouldAcceptNoneWithNoneAtTheOtherEndpoints", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IntrospectionEndpointAuthMethod: none, RevocationEndpointAuthMethod: none}},
		{name: "ShouldAcceptNoneWithPrivateKeyJWTAtTheRevocationEndpoint", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, RevocationEndpointAuthMethod: private, JSONWebKeysURI: jwksURI}},
		{name: "ShouldAcceptASecretMethodAtTheIntrospectionEndpointWithAnOmittedTokenMethod", metadata: oauth2.ClientRegistrationMetadata{IntrospectionEndpointAuthMethod: post}},
		{
			name:     "ShouldRejectNoneWithClientSecretBasicAtTheIntrospectionEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IntrospectionEndpointAuthMethod: basic},
			expected: "The 'introspection_endpoint_auth_method' value 'client_secret_basic' requires a client secret which is not issued when the 'token_endpoint_auth_method' value is 'none'.",
		},
		{
			name:     "ShouldRejectNoneWithClientSecretPostAtTheRevocationEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, RevocationEndpointAuthMethod: post},
			expected: "The 'revocation_endpoint_auth_method' value 'client_secret_post' requires a client secret which is not issued when the 'token_endpoint_auth_method' value is 'none'.",
		},
		{
			name:     "ShouldRejectNoneWithClientSecretJWTAtTheIntrospectionEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: none, IntrospectionEndpointAuthMethod: secret, IntrospectionEndpointAuthSigningAlg: "HS256"},
			expected: "The 'introspection_endpoint_auth_method' value 'client_secret_jwt' requires a client secret which is not issued when the 'token_endpoint_auth_method' value is 'none'.",
		},
		{name: "ShouldAcceptPrivateKeyJWTWithAKeyOfAnyAsymmetricAlgorithmWithoutARegisteredAlgorithm", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeys: keys(edKey)}},
		{name: "ShouldAcceptPrivateKeyJWTWithOneUsableKeyAmongOthers", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "ES256", JSONWebKeys: keys(rsaKey, jose.JSONWebKey{Key: &ec256.PublicKey, Use: "enc"}, ecKey)}},
		{name: "ShouldAcceptPrivateKeyJWTWithALabeledKey", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "PS256", JSONWebKeys: keys(jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048), Use: "sig", Algorithm: "PS256", KeyOps: []string{"verify"}})}},
		{name: "ShouldAcceptPrivateKeyJWTWithAnEd25519KeyForEdDSA", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "EdDSA", JSONWebKeys: keys(edKey)}},
		{name: "ShouldAcceptPrivateKeyJWTWithAnMLDSAKey", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "ML-DSA-44", JSONWebKeys: keys(mldsaKey)}},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAnMLDSAKeyOfOtherParameters",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "ML-DSA-65", JSONWebKeys: keys(mldsaKey)},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'token_endpoint_auth_signing_alg' value 'ML-DSA-65'.",
		},
		{name: "ShouldAcceptAnEndpointWithItsOwnAlgorithmAndAKeyForEach", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", RevocationEndpointAuthSigningAlg: "ES256", JSONWebKeys: keys(rsaKey, ecKey)}},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAKeyOfAnotherKeyType",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", JSONWebKeys: keys(ecKey)},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'token_endpoint_auth_signing_alg' value 'RS256'.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAKeyOfAnotherCurve",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "ES384", JSONWebKeys: keys(ecKey)},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'token_endpoint_auth_signing_alg' value 'ES384'.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAKeyOfAnotherAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", JSONWebKeys: keys(jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048), Algorithm: "PS256"})},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'token_endpoint_auth_signing_alg' value 'RS256'.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithOnlyAnEncryptionKey",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", JSONWebKeys: keys(jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048), Use: "enc"})},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'token_endpoint_auth_signing_alg' value 'RS256'.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithOnlyAnEncryptionKeyWithoutARegisteredAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeys: keys(jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048), Use: "enc"})},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAKeyOfAnEncryptionAlgorithmWithoutARegisteredAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeys: keys(jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048), Algorithm: "RSA-OAEP"})},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAKeyWhichDoesNotPermitVerify",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", JSONWebKeys: keys(jose.JSONWebKey{Key: rsaPublicKeyOfSize(2048), KeyOps: []string{"encrypt", "wrapKey"}})},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'token_endpoint_auth_signing_alg' value 'RS256'.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithoutAKeyForTheIntrospectionEndpointAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{IntrospectionEndpointAuthMethod: private, IntrospectionEndpointAuthSigningAlg: "ES256", JSONWebKeys: keys(rsaKey)},
			expected: "The 'introspection_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'introspection_endpoint_auth_signing_alg' value 'ES256'.",
		},
		{
			name:     "ShouldRejectTheInheritedPrivateKeyJWTMethodWithoutAKeyForTheRevocationEndpointAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", RevocationEndpointAuthSigningAlg: "ES256", JSONWebKeys: keys(rsaKey)},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires the 'jwks' value to have a key which can verify a signature of the 'revocation_endpoint_auth_signing_alg' value 'ES256'.",
		},
		{name: "ShouldAcceptPrivateKeyJWTWithJWKSURI", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeysURI: jwksURI}},
		{name: "ShouldAcceptPrivateKeyJWTWithJWKS", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: rsaPublicKeyOfSize(2048)}}}, TokenEndpointAuthSigningAlg: "RS256"}},
		{name: "ShouldAcceptClientSecretJWT", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: secret}},
		{name: "ShouldAcceptClientSecretJWTWithASymmetricAlgorithm", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: secret, TokenEndpointAuthSigningAlg: "HS512"}},
		{name: "ShouldAcceptASymmetricAlgorithmWithoutAnAssertionMethod", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: consts.ClientAuthMethodClientSecretBasic, TokenEndpointAuthSigningAlg: "HS256"}},
		{name: "ShouldAcceptAnOmittedMethod", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthSigningAlg: "RS256"}},
		{name: "ShouldAcceptPrivateKeyJWTAtOneEndpointAndClientSecretJWTAtAnother", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "RS256", JSONWebKeysURI: jwksURI, RevocationEndpointAuthMethod: secret, RevocationEndpointAuthSigningAlg: "HS256"}},
		{name: "ShouldNotApplyTheTokenEndpointAlgorithmToAnEndpointWithItsOwnMethod", metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: secret, TokenEndpointAuthSigningAlg: "HS256", IntrospectionEndpointAuthMethod: private, JSONWebKeysURI: jwksURI}},
		{
			name:     "ShouldRejectPrivateKeyJWTWithoutKeys",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAnEmptyJWKS",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeys: &jose.JSONWebKeySet{}},
			expected: "The 'token_endpoint_auth_method' value 'private_key_jwt' requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithAnEmptyJWKSAtTheRevocationEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{RevocationEndpointAuthMethod: private, JSONWebKeys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}},
			expected: "The 'revocation_endpoint_auth_method' value 'private_key_jwt' requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithoutKeysAtTheIntrospectionEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{IntrospectionEndpointAuthMethod: private},
			expected: "The 'introspection_endpoint_auth_method' value 'private_key_jwt' requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithoutKeysAtTheRevocationEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: consts.ClientAuthMethodClientSecretPost, RevocationEndpointAuthMethod: private},
			expected: "The 'revocation_endpoint_auth_method' value 'private_key_jwt' requires either the 'jwks' or 'jwks_uri' value to be registered.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithASymmetricAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, TokenEndpointAuthSigningAlg: "HS256", JSONWebKeysURI: jwksURI},
			expected: "The 'token_endpoint_auth_signing_alg' value 'HS256' is a symmetric algorithm which the 'token_endpoint_auth_method' value 'private_key_jwt' can not use.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithASymmetricAlgorithmAtTheIntrospectionEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{IntrospectionEndpointAuthMethod: private, IntrospectionEndpointAuthSigningAlg: "HS384", JSONWebKeysURI: jwksURI},
			expected: "The 'introspection_endpoint_auth_signing_alg' value 'HS384' is a symmetric algorithm which the 'introspection_endpoint_auth_method' value 'private_key_jwt' can not use.",
		},
		{
			name:     "ShouldRejectPrivateKeyJWTWithASymmetricAlgorithmAtTheRevocationEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{RevocationEndpointAuthMethod: private, RevocationEndpointAuthSigningAlg: "HS512", JSONWebKeysURI: jwksURI},
			expected: "The 'revocation_endpoint_auth_signing_alg' value 'HS512' is a symmetric algorithm which the 'revocation_endpoint_auth_method' value 'private_key_jwt' can not use.",
		},
		{
			name:     "ShouldRejectASymmetricAlgorithmForTheInheritedPrivateKeyJWTMethod",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: private, JSONWebKeysURI: jwksURI, RevocationEndpointAuthSigningAlg: "HS256"},
			expected: "The 'revocation_endpoint_auth_signing_alg' value 'HS256' is a symmetric algorithm which the 'token_endpoint_auth_method' value 'private_key_jwt' can not use.",
		},
		{
			name:     "ShouldRejectClientSecretJWTWithAnAsymmetricAlgorithm",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: secret, TokenEndpointAuthSigningAlg: "RS256"},
			expected: "The 'token_endpoint_auth_signing_alg' value 'RS256' is not a symmetric algorithm which the 'token_endpoint_auth_method' value 'client_secret_jwt' requires.",
		},
		{
			name:     "ShouldRejectClientSecretJWTWithAnAsymmetricAlgorithmAtTheIntrospectionEndpoint",
			metadata: oauth2.ClientRegistrationMetadata{IntrospectionEndpointAuthMethod: secret, IntrospectionEndpointAuthSigningAlg: "ES256"},
			expected: "The 'introspection_endpoint_auth_signing_alg' value 'ES256' is not a symmetric algorithm which the 'introspection_endpoint_auth_method' value 'client_secret_jwt' requires.",
		},
		{
			name:     "ShouldRejectAnAsymmetricAlgorithmForTheInheritedClientSecretJWTMethod",
			metadata: oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: secret, RevocationEndpointAuthSigningAlg: "PS256", JSONWebKeysURI: jwksURI},
			expected: "The 'revocation_endpoint_auth_signing_alg' value 'PS256' is not a symmetric algorithm which the 'token_endpoint_auth_method' value 'client_secret_jwt' requires.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAuthMethodCredentials(&tc.metadata)

			if tc.expected == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), prefix+tc.expected)
		})
	}
}

func TestLocalValidatorRejectsAnAuthMethodWithoutItsCredentials(t *testing.T) {
	config := withTestCapabilities(&oauth2.Config{ScopeStrategy: oauth2.ExactScopeStrategy, AudienceStrategy: oauth2.DefaultAudienceStrategy})

	testCases := []struct {
		name      string
		validator *LocalValidator
	}{
		{"ShouldRejectARegistration", NewLocalValidator(config)},
		{"ShouldRejectAMetadataDocument", NewLocalMetadataDocumentValidator(config)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.validator.ValidateClientRegistrationMetadata(t.Context(), nil, &oauth2.ClientRegistrationMetadata{
				RedirectURIs:            []string{"https://example.com/cb"},
				TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT,
			})

			require.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'token_endpoint_auth_method' value 'private_key_jwt' requires either the 'jwks' or 'jwks_uri' value to be registered.")
		})
	}
}

func rsaPublicKeyOfSize(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))

	return &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}
}
