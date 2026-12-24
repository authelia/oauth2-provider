// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"sync/atomic"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/hmac"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	testClientIDPublic       = "public-client"
	testClientIDLifespan     = "custom-lifespan-client"
	testClientIDResponseMode = "response-mode-client"
	testState                = "12345678901234567890"
	testClientIDRAR          = "rar-client"
	testClientSecret         = "foobar"
	testSubject              = "foo-sub"
	testScopeOAuth2          = "oauth2"
)

const (
	firstKeyID  = "123"
	secondKeyID = "321"

	firstJWTBearerIssuer  = "first@example.com"
	secondJWTBearerIssuer = "second@example.com"

	firstJWTBearerSubject  = "first-service-client"
	secondJWTBearerSubject = "second-service-client"

	tokenURL          = "https://www.authelia.com/api"
	tokenRelativePath = "/token"
)

const (
	idjagIdPClientID       = "wiki"
	idjagRSClientID        = "wiki-at-chat"
	idjagClientSecret      = "foobar"
	idjagSubject           = "alice"
	idjagScope             = "chat.read"
	idjagResourcePath      = "/api"
	idjagACR               = "urn:example:acr:mfa"
	idjagAMR               = "otp"
	idjagAuthAge           = 2 * time.Minute
	idjagSecretHash        = "$2a$04$6i/O2OM9CcEVTRLq9uFDtOze4AtISH79iYkZeEUsos4WzWtCnJ52y"
	idjagStoreMemory       = "MemoryStore"
	idjagStoreHydrate      = "HydratingMemoryStore"
	idjagOtherScope        = "chat.write"
	idjagOtherTarget       = "https://other.example/api"
	idjagProofMatch        = "matching"
	idjagProofOther        = "other"
	idjagEnvironmentTarget = "environment"
	idjagInitiate          = "initiate"
	idjagStatus            = "status"
	idjagDetailsInitiate   = `[{"type":"payment_initiation","actions":["initiate"]}]`
	idjagDetailsStatus     = `[{"type":"payment_initiation","actions":["status"]}]`
	idjagDetailsForeign    = `[{"type":"chat_read","actions":["read"]}]`
	idjagAccount           = "account-1"
	idjagLargeNumber       = "12345678901234567890"
)

const (
	oidckbClientID     = "oidckb-client"
	oidckbClientSecret = "foobar"
)

var (
	firstPrivateKey, _  = rsa.GenerateKey(rand.Reader, 2048)
	secondPrivateKey, _ = rsa.GenerateKey(rand.Reader, 2048)
)

var store = &storage.MemoryStore{
	Clients: map[string]oauth2.Client{
		"my-client": &oauth2.DefaultClient{
			ID:            "my-client",
			ClientSecret:  oauth2.NewBCryptClientSecret(`$2a$04$6i/O2OM9CcEVTRLq9uFDtOze4AtISH79iYkZeEUsos4WzWtCnJ52y`),
			RedirectURIs:  []string{"http://localhost:3846/callback"},
			ResponseTypes: []string{consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowBoth, consts.ResponseTypeHybridFlowIDToken, consts.ResponseTypeHybridFlowToken, consts.ResponseTypeHybridFlowBoth},
			GrantTypes:    []string{consts.GrantTypeImplicit, consts.GrantTypeRefreshToken, consts.GrantTypeAuthorizationCode, consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeClientCredentials},
			Scopes:        []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID},
			Audience:      []string{tokenURL},
		},
		testClientIDLifespan: &oauth2.DefaultClientWithCustomTokenLifespans{
			DefaultClient: &oauth2.DefaultClient{
				ID:                   testClientIDLifespan,
				ClientSecret:         oauth2.NewBCryptClientSecret(`$2a$04$6i/O2OM9CcEVTRLq9uFDtOze4AtISH79iYkZeEUsos4WzWtCnJ52y`),
				RotatedClientSecrets: []oauth2.ClientSecret{oauth2.NewBCryptClientSecret(`$2a$04$4X4/mCFdQ9tmfjSBBk6RNOhg0MtKE0ql7BPyMHDuiuq7YeY6wGlh.`)},
				RedirectURIs:         []string{"http://localhost:3846/callback"},
				ResponseTypes:        []string{consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowBoth, consts.ResponseTypeHybridFlowIDToken, consts.ResponseTypeHybridFlowToken, consts.ResponseTypeHybridFlowBoth},
				GrantTypes:           []string{consts.GrantTypeImplicit, consts.GrantTypeRefreshToken, consts.GrantTypeAuthorizationCode, consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeClientCredentials},
				Scopes:               []string{"oauth2", consts.ScopeOpenID, "photos", consts.ScopeOffline},
			},
			TokenLifespans: &internal.TestLifespans,
		},
		testClientIDPublic: &oauth2.DefaultClient{
			ID:            testClientIDPublic,
			Public:        true,
			RedirectURIs:  []string{"http://localhost:3846/callback"},
			ResponseTypes: []string{consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeHybridFlowIDToken},
			GrantTypes:    []string{consts.GrantTypeImplicit, consts.GrantTypeRefreshToken, consts.GrantTypeAuthorizationCode},
			Scopes:        []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID},
			Audience:      []string{tokenURL},
		},
	},
	Users: map[string]storage.MemoryUserRelation{
		"peter": {
			Username: "peter",
			Password: "secret",
		},
	},
	RFC7523TrustedIssuers: map[string]oauth2.RFC7523TrustedIssuer{
		firstJWTBearerIssuer: createRFC7523TrustedIssuer(
			firstJWTBearerIssuer,
			firstKeyID,
			firstPrivateKey.Public(),
			[]string{"oauth2", "gitlab", "example.com", "docker"},
			[]string{tokenURL, "https://example.com"},
		),
		secondJWTBearerIssuer: createRFC7523TrustedIssuer(
			secondJWTBearerIssuer,
			secondKeyID,
			secondPrivateKey.Public(),
			[]string{"oauth2"},
			[]string{tokenURL, "https://example.com"},
		),
	},
	RFC7523Subjects: map[storage.RFC7523SubjectKey]string{
		{Issuer: firstJWTBearerIssuer, Subject: firstJWTBearerSubject}:   firstJWTBearerSubject,
		{Issuer: secondJWTBearerIssuer, Subject: secondJWTBearerSubject}: secondJWTBearerSubject,
	},
	ClientAssertionJTIs:    map[storage.JTIMarker]time.Time{},
	RFC7523JTIs:            map[storage.JTIMarker]time.Time{},
	TokenExchangeJTIs:      map[storage.JTIMarker]time.Time{},
	AuthorizeCodes:         map[string]storage.StoreAuthorizeCode{},
	PKCES:                  map[string]oauth2.Requester{},
	AccessTokens:           map[string]oauth2.Requester{},
	RefreshTokens:          map[string]storage.StoreRefreshToken{},
	IDSessions:             map[string]oauth2.Requester{},
	AccessTokenRequestIDs:  map[string]map[string]struct{}{},
	RefreshTokenRequestIDs: map[string]string{},
	PARSessions:            map[string]oauth2.AuthorizeRequester{},
}

var openid4vpTestNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

var accessTokenLifespan = time.Hour

var authCodeLifespan = time.Minute

var hmacStrategy = &hoauth2.HMACCoreStrategy{
	Enigma: &hmac.HMACStrategy{
		Config: &oauth2.Config{
			GlobalSecret: []byte("some-super-cool-secret-that-nobody-knows"),
		},
	},
	Config: &oauth2.Config{
		AccessTokenLifespan:   accessTokenLifespan,
		AuthorizeCodeLifespan: authCodeLifespan,
	},
}

var defaultRSAKey = gen.MustRSAKey()

var jwtStrategy = &hoauth2.JWTProfileCoreStrategy{
	Strategy: &jwt.DefaultStrategy{
		Config: &oauth2.Config{},
		Issuer: jwt.NewDefaultIssuerRS256Unverified(defaultRSAKey),
	},
	Config:           &oauth2.Config{},
	HMACCoreStrategy: hmacStrategy,
}

var oidckbProofSeq atomic.Uint64

const (
	cibaPingClientID          = "ciba-ping-client"
	cibaPingNotificationToken = "ping-notification-token"
)

const (
	cibaClientID           = "ciba-client"
	cibaKeyBindingClientID = "ciba-key-binding-client"
	cibaMTLSClientID       = "ciba-mtls-client"
	cibaMTLSSubjectDN      = "CN=ciba-mtls-client"
	cibaCertificateHdr     = "X-Client-Certificate"
	cibaScope              = consts.ScopeOpenID + " " + consts.ScopeOffline
)

const (
	cibaPushClientID          = "ciba-push-client"
	cibaPushMTLSClientID      = "ciba-push-mtls-client"
	cibaPushNotificationToken = "push-notification-token"
	cibaPushEndpoint          = "https://client.example.com/cb"
)

const cimdIssuer = "https://as.example.com"

const (
	chainingClientA         = "chain-a"
	chainingClientB         = "chain-b"
	chainingClientOtherB    = "other-b"
	chainingSubject         = "peter"
	chainingSubjectB        = "b-peter"
	chainingActor           = "https://svc.a.example"
	chainingScope           = "photos"
	chainingScopeAdmin      = "admin"
	chainingGrantIssuerPath = "/grants"
	chainingIntrospectPath  = "/introspect"
	chainingError           = "error"

	chainingErrorDescription  = "error_description"
	chainingTrustingTokenType = "urn:example:token-type:trusting-jwt"
)

const idjagCertificateHeader = "X-Client-Certificate"

const (
	introspectFirstCore      = "CoreFirst"
	introspectFirstStateless = "StatelessFirst"
	introspectPrefixed       = "Prefixed"
	introspectUnprefixed     = "Unprefixed"
	introspectPrefix         = "authelia_%s_"
	introspectForeignToken   = "foreign-token"
	introspectJWTShapedToken = "aaa.bbb.ccc"
	introspectClientID       = "client"
)

const (
	ssfTestServerClient     = "authorization-server"
	ssfTestDownstreamClient = "downstream"

	ssfTestTokenPrefix = "tok-"
	ssfTestPushSecret  = "Bearer cHVzaC1zZWNyZXQ"
	ssfTestPushRotated = "Bearer cm90YXRlZC1zZWNyZXQ"
	ssfTestPushPath    = "/ssf/push/"
	ssfTestPollPath    = "/ssf/poll/"

	ssfTestUpstreamEmail = "user@upstream.example.com"
	ssfTestPrincipal     = "user-1"
	ssfTestPairwise      = "pairwise-user-1"

	ssfTestLongPoll = 200 * time.Millisecond
)

const (
	exchangeRARGranted               = `[{"type":"payment_initiation","actions":["initiate","status"],"instructedAmount":{"currency":"EUR","amount":"123.50"}}]`
	exchangeRARStatus                = `[{"type":"payment_initiation","actions":["status"],"instructedAmount":{"currency":"EUR","amount":"123.50"}}]`
	exchangeRARMixed                 = `[{"type":"payment_initiation","actions":["initiate","status"],"instructedAmount":{"currency":"EUR","amount":"123.50"}},{"type":"account_information","actions":["list_accounts"]}]`
	exchangeRARRequestStatus         = `[{"type":"payment_initiation","actions":["status"]}]`
	exchangeRARRequestCancel         = `[{"type":"payment_initiation","actions":["cancel"]}]`
	exchangeRARRequestPayments       = `[{"type":"payment_initiation"}]`
	exchangeRARRequestAccounts       = `[{"type":"account_information"}]`
	exchangeRARErrorInvalid          = "invalid_authorization_details"
	exchangeRARStoreMemory           = "MemoryStore"
	exchangeRARStoreHydrating        = "HydratingMemoryStore"
	exchangeRAROwnerClientID         = "rar-exchange-owner"
	exchangeRARAudience              = "https://resource.example.com"
	exchangeRARIssuer                = "https://issuer.example.com"
	authorizationDetailsTypeAccounts = "account_information"
)

var cibaClientCA, cibaClientCAKey = gen.MustCertificateAndKey(gen.CertificateOptions{Subject: pkix.Name{CommonName: "ciba-client-ca"}, IsCA: true})

var cibaPushStores = []struct {
	name string
	new  func() (any, map[string]oauth2.Client)
}{
	{name: idjagStoreMemory, new: func() (any, map[string]oauth2.Client) {
		s := storage.NewMemoryStore()
		return s, s.Clients
	}},
	{name: idjagStoreHydrate, new: func() (any, map[string]oauth2.Client) {
		s := storage.NewHydratingMemoryStore()
		return s, s.Clients
	}},
}

const (
	federationFetcherClient      = "client"
	federationFetcherApplication = "application"

	federationShortLifetime = 30 * time.Second
)

const federationAttacker = "https://attacker.example/callback"

const (
	federationOP           = "https://op.example"
	federationAnchor       = "https://anchor.example"
	federationOtherAnchor  = "https://other.example"
	federationIntermediate = "https://intermediate.example"
	federationRP           = "https://rp.example"

	federationHostOP           = "op.example"
	federationHostAnchor       = "anchor.example"
	federationHostIntermediate = "intermediate.example"
	federationHostRP           = "rp.example"

	federationCallback = federationRP + "/callback"
	federationSubject  = "peter"
	federationKeyID    = "rp"

	federationRegisterPath  = "/federation/register"
	federationDiscoveryPath = "/.well-known/openid-configuration"

	federationFormType = "application/x-www-form-urlencoded"

	federationVerifier = "somechallengesomechallengesomechallengesomechallengesomechallengesomechallenge"

	federationFetcherStatements   = "statements"
	federationFetcherRegistration = "registration"
	federationFetcherRequest      = "request"
	federationFetcherJWKS         = "jwks"
	federationFetcherOrdinary     = "ordinary"

	federationFetcherParty = "party"
)
