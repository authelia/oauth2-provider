// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"errors"

	"authelia.com/provider/oauth2/internal/consts"
)

const (
	testEndpoint = "https://auth.example.com/register"
	testClientID = "abc"

	testGlobalSecret             = "super-duper-secret-that-is-at-least-32-bytes"
	testRegistrationGlobalSecret = "a-completely-different-secret-at-least-32b"

	testOnboardingClientID = "onboarding"
	testManagedClientID    = "client-a"
	testCaseSurfacePolicy  = "ShouldSurfaceThePolicy"

	testAuthorizationDetailsTypeUnknown = "unknown"
	testAuthorizationDetailsTypeOther   = "other"

	testRegistrationScope    = "authelia:oauth2:dynamic-client-registration"
	testJWTIssuer            = "https://auth.example.com"
	testJWTOtherIssuer       = "https://auth.example.co"
	testJWTCounterKey        = "session:" + testJWTRequestID
	testJWTRequestID         = "creation-token-request"
	testJWTTrustedIssuer     = "https://trusted.example.com"
	testJWTTrustedCounterKey = `jwt:["https://trusted.example.com","j1"]`
	testScopeRead            = "read"
	testAudienceWrong        = "urn:wrong"
)

var (
	errTestCreateSessionFailed = errors.New("create access token session failed")
	errTestUpdateClientFailed  = errors.New("update client failed")
	errTestGetClientFailed     = errors.New("get client failed")
)

const testPatchedRedirectURI = "https://example.com/other"

const (
	policyHandlerKey      = "session:example"
	policyHandlerOtherKey = "session:other"
	policyHandlerRedirect = "https://a.apps.example.com/oauth/callback"
	policyHandlerPattern  = "^https://[a-z0-9-]+\\.apps\\.example\\.com/oauth/callback$"

	policyHintLimitReached = "The presented Client Registration Token has reached its registration limit."
)

const testSectorIdentifierURI = "https://example.com/sector.json"

const (
	policyErrorPrefix = "The value of one of the client metadata fields is invalid and the server has rejected this request. "
	redirectPrefix    = "The value of one or more redirection URIs is invalid. "

	policyTestClientName = "client_name"
	invalidTokenPrefix   = "The access token provided is expired, revoked, malformed, or invalid for other reasons. "

	policyTestCustom    = "my_attr"
	policyTestProfile   = "profile"
	policyTestEmail     = "email"
	policyTestOther     = "other_attr"
	policyTestTimetable = "timetable.read"

	policyMemberRedirectURIs = "redirect_uris"
	policyMemberAuthMethod   = "token_endpoint_auth_method"
	policyMemberAuthTime     = "require_auth_time"
	policyMemberContacts     = "contacts"

	policyMemberDefaultMaxAge             = "default_max_age"
	policyMemberAuthorizationDetailsTypes = "authorization_details_types"
	policyMemberEncryptedResponseKID      = "id_token_encrypted_response_kid"
	policyMemberIntrospectionSignedAlg    = "introspection_signed_response_alg"
	policyMemberUserinfoSignedKeyID       = "userinfo_signed_response_kid"

	policyTestAlgPS256       = "PS256"
	policyTestAlgRSAOAEP256  = "RSA-OAEP-256"
	policyTestKeyID          = "k1"
	policyHintInvalidPattern = "The registration policy member 'scope' rule 'pattern' is not a valid regular expression."

	policyHintUnevaluable = "The 'my_attr' value is not a type the registration policy can evaluate."

	policyHintNotObject       = "The registration policy must be a JSON object."
	policyHintScopeExactlyOne = "The registration policy member 'scope' must hold exactly one of 'pattern', 'one_of' or 'subset_of'."
	policyHintMaxPositive     = "The registration policy member 'max_registrations' must be a positive integer."
)

const (
	testStatementIssuer      = "https://statements.example.com"
	testStatementOtherIssuer = "https://other-statements.example.com"
	testStatementKeyID       = "statement-1"
	testStatementSoftwareID  = "4NRB1-0XZABZI9E6-5SM3R"
	testMetadataClientName   = "client_name"
	testMetadataSoftwareID   = "software_id"
	testStatementNotAJWT     = "not-a-jwt"
	testStatementRedirectURI = "https://client.example.com/cb"
	testStatementClientName  = "From Statement"
	testStatementVendorValue = "enabled"
	testStatementVendorClaim = "https://statements.example.com/vendor_feature"

	testStatementLargeNumberName = "https://client.example.com/large_number"
	testStatementLargeNumber     = "9007199254740993"

	testStatementUnapprovedReason = "The software statement issuer 'https://statements.example.com' is not approved."
	testStatementNotSignedReason  = "is not a signed JWT"
	testUnexpectedHS256Reason     = "unexpected signature algorithm 'HS256'"
	testStatementInvalidTypReason = "token was signed with an invalid typ"
	testStatementType             = consts.JSONWebTokenTypeSoftwareStatement

	testStatementCustomType         = "ssa+jwt"
	testStatementNoSoftwareIDReason = "the software statement does not have a 'software_id' claim"
	testStatementUnchanged          = "Unchanged"
)

const capabilitiesRedirectURI = "https://example.com/capabilities"

const (
	pairwiseSectorIdentifierURI = "https://example.com/sector.json"
	pairwiseHostlessRedirectURI = "com.example.app:/cb"
	pairwiseHostlessExpected    = "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'subject_type' value 'pairwise' requires a 'sector_identifier_uri' when a 'redirect_uris' value has no host."
)

var errTestCreateClientFailed = errors.New("create client failed")

var errTestDeleteClientFailed = errors.New("delete client failed")
