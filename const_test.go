// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"errors"
	"flag"
	"sync"
	"time"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
)

const (
	prefixSchemeBasic = "Basic "
)

const testCredentialIssuer = "https://issuer.example.com"

const (
	testCredentialEndpoint      = testCredentialIssuer + "/credential"
	testCredentialNonceURL      = testCredentialIssuer + "/nonce"
	testCredentialTokenURL      = testCredentialIssuer + "/token"
	testCredentialClientID      = "wallet"
	testCredentialClientSecret  = "wallet-secret"
	testCredentialRedirectURI   = "https://wallet.example.com/cb"
	testCredentialStatusURI     = "https://status.example.com/lists/1"
	testCredentialVCT           = "urn:eudi:pid:1"
	testCredentialOfferEndpoint = testCredentialIssuer + "/credential-offer"
	testDeferredEndpoint        = testCredentialIssuer + "/deferred_credential"
	testNotificationEndpoint    = testCredentialIssuer + "/notification"
)

const (
	testRARDetailsJSON              = `[{"type":"payment_initiation","actions":["initiate"]}]`
	testRARMalformedJSON            = "not json"
	testRARNullJSON                 = "null"
	testRARMemberType               = "type"
	testRARMemberActions            = "actions"
	testRARMemberCreditorName       = "creditorName"
	testRARMemberCustom             = "custom"
	testRARTypeOther                = "other"
	testRARActionInitiate           = "initiate"
	testRARActionStatus             = "status"
	testRARActionRead               = "read"
	testRARActionWrite              = "write"
	testRARIdentifierOther          = "acct-2"
	testRARValueChanged             = "changed"
	testRARDataTypeBalance          = "balance"
	testRARDataTypeAll              = "all"
	testRARPrivilegeAdmin           = "admin"
	testRARLocationA                = "https://a.example.com"
	testRARLocationB                = "https://b.example.com"
	testRARCreditorName             = "Merchant A"
	testRARClientID                 = "rar-client"
	testRARIssuer                   = "https://auth.example.com"
	testRARKeyID                    = "rs256-sig"
	testRARHintNotArray             = "The 'authorization_details' parameter must be a JSON array."
	testRARHintNotObject            = "The 'authorization_details' parameter element at index 0 must be a JSON object."
	testRARHintMissingType          = "The 'authorization_details' parameter element at index 0 must have a non-empty 'type'."
	testRARHintTypeNotAllowed       = "The OAuth 2.0 Client is not allowed to request one or more of the authorization details types."
	testRARHintNullPrivileges       = "The 'authorization_details' parameter element at index 0 member 'privileges' must not be null."
	testRARHintMaxObjectsDefault    = "The 'authorization_details' parameter must not contain more than 32 authorization details objects."
	testRARHintNotGranted           = "The requested authorization details of type 'payment_initiation' were not granted by the resource owner."
	testRARErrNotContained          = "the requested details are not contained in the granted details"
	testRARErrPrivilegeNotPermitted = "the 'privileges' value 'admin' is not permitted"
	testRARHintClientCredentials    = "The 'authorization_details' parameter is not supported for grant type 'client_credentials'."
)

const (
	attestationTestIssuer         = "https://as.example"
	attestationTestClientID       = "https://wallet.example"
	attestationTestOtherClientID  = "https://other-wallet.example"
	attestationTestSecretClientID = "https://secret-client.example"
	attestationTestMTLSClientID   = "https://mtls-client.example"
	attestationTestStatusURI      = "https://status.example/statuslists/1"
)

const testPBES2RequestObjectSecret = "foobarfoobarfoobarfoobarfoobarfoobar"

const bclTestIssuer = "https://op.example/"

const introspectionCredentialURL = "https://as.example.com/introspect"

const testClientSecretKeyIDSecret = "foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobarfoobarfoobarfoob"

const logoutTestIssuer = "https://issuer.example/"

var attestationTestNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

var statusTestNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

const (
	statusTestIssuer      = "https://issuer.example"
	statusTestEndpoint    = "https://issuer.example/statuslists"
	statusTestAggregation = "https://issuer.example/statuslists-aggregation"
)

var bclTestKey = gen.MustRSAKey()

var (
	testClientSecretFoo     = mustNewBCryptClientSecretPlain("foo")
	testClientSecretBar     = mustNewBCryptClientSecretPlain("bar")
	testClientSecret1234    = mustNewBCryptClientSecretPlain("1234")
	testClientSecretComplex = mustNewBCryptClientSecretPlain("foo %66%6F%6F@$<~!^")
)

var logoutTestKey = gen.MustRSAKey()

const internalBindingTestGrantType = "urn:test:params:grant-type:internal"

const cibaDecisionTestRequestID = "request-id"

const (
	cibaPushTestClientID  = "push-client"
	cibaPushTestRequestID = "push-request-id"
	cibaPushTestToken     = "push-notification-token"
	cibaPushTestEndpoint  = "https://client.example.com/cb"
)

const (
	cibaFAPITestAuthorizationDetails = `[{"type":"payment_initiation","actions":["initiate"]}]`
	cibaFAPITestHintBindingMessage   = "The 'binding_message' parameter is required."
	cibaFAPITestBindingMessage       = "W4SCT"
	cibaFAPITestStoreMemory          = "MemoryStore"
	cibaFAPITestStoreHydrating       = "HydratingMemoryStore"
)

const (
	cibaTestIssuer = "https://as.example.com"
	cibaTestURL    = "https://as.example.com/ciba"
	cibaTestSecret = "0123456789abcdef0123456789abcdef"
	cibaTestKID    = "ciba-kid"

	cibaTestClientPoll           = "poll"
	cibaTestClientPing           = "ping"
	cibaTestClientPush           = "push"
	cibaTestClientNoMode         = "no-mode"
	cibaTestClientUserCode       = "user-code"
	cibaTestClientSigned         = "signed"
	cibaTestClientPairwiseBasic  = "pairwise-basic"
	cibaTestClientPairwisePKJWT  = "pairwise-pkjwt"
	cibaTestClientOther          = "other"
	cibaTestNotificationEndpoint = "https://client.example.com/cb"

	cibaTestClientPollNoGrant    = "poll-no-grant"
	cibaTestClientPingNoGrant    = "ping-no-grant"
	cibaTestClientPushNoGrant    = "push-no-grant"
	cibaTestClientPingHTTP       = "ping-http"
	cibaTestClientPushNoEndpoint = "push-no-endpoint"
	cibaTestClientIDTEncRSA15    = "id-token-rsa1_5"
	cibaTestClientATRSA15        = "access-token-rsa1_5"

	cibaTestClientBindingMessageWaived   = "binding-message-waived"
	cibaTestClientBindingMessageRequired = "binding-message-required"
)

const (
	cibaSignedTestClientES256        = "signed-es256"
	cibaSignedTestClientHS256        = "signed-hs256"
	cibaSignedTestClientUnregistered = "signed-unregistered"
)

const (
	cibaTestSubject = "alice"
	cibaTestNonce   = "nonce"
)

const (
	audienceTestIssuer   = "https://as.example.com"
	audienceTestTokenURL = "https://as.example.com/token"
	audienceTestMTLSURL  = "https://mtls.as.example.com/token"
	audienceTestPARURL   = "https://as.example.com/par"
	audienceTestRevURL   = "https://as.example.com/revoke"
	audienceTestIntURL   = "https://as.example.com/introspect"
	audienceTestDevURL   = "https://as.example.com/device"
	audienceTestCIBAURL  = "https://as.example.com/ciba"
	audienceTestCIBAMTLS = "https://mtls.as.example.com/ciba"
	audienceTestListed   = "https://legacy.example.com"
	audienceTestOther    = "https://other.example.com"
	audienceTestSecret   = "0123456789abcdef0123456789abcdef"

	audienceTestRSA = "rsa"
	audienceTestHS  = "hs"
	audienceTestES  = "es"

	audienceTestPAR           = "par"
	audienceTestDevice        = "device"
	audienceTestBackChannel   = string(ClientAuthEndpointBackChannelAuthentication)
	audienceTestRevocation    = string(ClientAuthEndpointRevocation)
	audienceTestIntrospection = string(ClientAuthEndpointIntrospection)

	audienceTestErrInvalid  = "invalid audience"
	audienceTestErrSole     = "sole audience value"
	audienceTestErrSingle   = "must carry exactly one of"
	audienceTestErrNoIssuer = "no issuer identifier configured"
	audienceTestErrString   = "must be carried as a string"
)

const (
	clientAuthenticationEndpointErrorClientID = "client"
	clientAuthenticationEndpointErrorSecret   = "foobarfoobarfoobarfoobar"
)

const authMethodsTestSecret = "0123456789abcdef0123456789abcdef"

const testDiscoveryACRValue = "urn:example:acr:mfa"
const testDiscoveryClientSecret = "a-client-secret-of-at-least-sixty-four-bytes-for-every-algorithm-0123"

const (
	capabilityResponseTypes capabilityMethod = iota
	capabilityGrantTypes
	capabilityCodeChallengeMethods
	capabilityIDTokenSigningAlgValues
	capabilityRFC8693TokenTypes
)

const (
	grantManagementAPIIssuer       = "https://as.example.com"
	grantManagementAPIClientA      = "grant-client-a"
	grantManagementAPIClientB      = "grant-client-b"
	grantManagementAPIClientSecret = "grant-client-secret"
	grantManagementAPIRedirectURI  = "https://client.example.com/cb"
)

const testSignedResponseKeyIDEC = "signed-response-ec"

const introspectorErrorTestToken = "introspector-error-test-token"

const outboundLocation = "https://registrant.example.com/location"

const scriptClientID = "script-client"

const (
	serverFailureKeySetPath = "/secret/internal/path"
	serverFailureKeySetHint = "The JSON Web Key Set of the client could not be retrieved."
)

const testSessionStateVector = "55e7772805a89ed2978b550be77a17cd8d24087231f6fb1fa4ce01fb192c60fe.SALT1234"

const ssfPollURL = "https://ssf.example.com/ssf/poll"

const (
	ssfPushSecret = "Bearer super-secret-value"
	ssfPushToken  = "the.set.token"
)

const (
	ssfHandlerIssuer   = "https://ssf.example.com"
	ssfHandlerAudience = "https://ssf.example.com/ssf"
	ssfHandlerURL      = "https://ssf.example.com/ssf/stream"
	ssfHandlerSecret   = "Bearer rx-secret-value"
	ssfEventSessionRev = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	ssfEventCredChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	ssfEventOther      = "https://schemas.openid.net/secevent/caep/event-type/other"
)

const (
	ssfHeaderEmpty = "<empty>"
	ssfHeaderNull  = "<null>"
)

const ssfStatusURL = "https://ssf.example.com/ssf/status"

const ssfVerifyURL = "https://ssf.example.com/ssf/verify"

const (
	userinfoIssuer   = "https://auth.example.com"
	userinfoURL      = "https://auth.example.com/userinfo"
	userinfoToken    = "userinfo-token"
	userinfoClientID = "userinfo-client"

	userinfoClientSecret = "foobarfoobarfoobarfoobarfoobar12"
)

var cibaDecisionTestStores = []struct {
	name string
	new  func() cibaDecisionTestStore
}{
	{"MemoryStore", func() cibaDecisionTestStore { return storage.NewMemoryStore() }},
	{"HydratingMemoryStore", func() cibaDecisionTestStore { return storage.NewHydratingMemoryStore() }},
}

var cibaPushTestStores = []struct {
	name string
	new  func() (any, *storage.MemoryStore)
}{
	{"MemoryStore", func() (any, *storage.MemoryStore) {
		s := storage.NewMemoryStore()

		return s, s
	}},
	{"HydratingMemoryStore", func() (any, *storage.MemoryStore) {
		s := storage.NewHydratingMemoryStore()

		return s, s.MemoryStore
	}},
}

var errCIBAPushTestRefresh = errors.New("refresh token storage unavailable")

var errCredentialOfferTestStrategy = errors.New("credential offer handle failure")

var errCIBADecisionTestHandler = errors.New("openid connect session storage unavailable")

var update = flag.Bool("update", false, "update the golden files")

var grantManagementAPIStores = []struct {
	name string
	new  func() (any, *storage.MemoryStore)
}{
	{"MemoryStore", func() (any, *storage.MemoryStore) {
		store := storage.NewMemoryStore()

		return store, store
	}},
	{"HydratingMemoryStore", func() (any, *storage.MemoryStore) {
		store := storage.NewHydratingMemoryStore()

		return store, store.MemoryStore
	}},
}

var ssfPushClient = &DefaultClient{ID: "a"}

var errSSFDriver = errors.New("driver failure with secret dsn")

var errSSFSign = errors.New("sign failed")

const (
	federationTestIssuer   = "https://op.example"
	federationTestEndpoint = "https://op.example/authorize"
	federationTestEntity   = "https://rp.example/entity"
	federationTestOrdinary = "ordinary"
	federationTestCallback = "https://rp.example/callback"
	federationTestHostile  = "https://attacker.example/callback"
	federationTestState    = "a-state-of-some-length"
	federationTestPAR      = "urn:ietf:params:oauth:request_uri:"

	federationTestParameter = "openid_federation_request_object"
)

const federationTestJTI = "a-jti"

var federationTestDecryptionKey = sync.OnceValue(gen.MustRSAKey)

const federationTestCertificateHeader = "X-Forwarded-Client-Cert"

const (
	federationTestToken         = "Token"
	federationTestPushed        = "Pushed"
	federationTestIntrospection = "Introspection"
	federationTestRevocation    = "Revocation"
	federationTestDevice        = "Device"
	federationTestBackChannel   = "BackChannel"
)

var federationTestEndpoints = []string{federationTestToken, federationTestPushed, federationTestIntrospection, federationTestRevocation, federationTestDevice, federationTestBackChannel}

var errTestDeferredDenied = errors.New("the review rejected the application")

var errTestDeferredDelete = errors.New("the deferred transaction store is unavailable")

var errTestNotificationHook = errors.New("the notification queue is unavailable")

var errTestNotificationCreate = errors.New("the notification store is unavailable")

const (
	testFederationRegistration = "https://auth.example.com/federation/register"
	testFederationSignedJWKS   = "https://auth.example.com/signed_jwks.jose"
	testFederationNoMethod     = "requires TokenEndpointAuthMethods with 'self_signed_tls_client_auth' and MTLSEnabled, or with 'private_key_jwt' and an asymmetric algorithm in ClientAssertionSigningAlgValues"
)

const hintRequestTooLong = "The request query, body, or combined size was too large."
