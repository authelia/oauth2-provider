// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

const testTokenEndpoint = "https://as.example.com/token"

const (
	rrbClientID    = "rotation-binding-client"
	rrbRedirectURI = "https://rp.example.com/cb"
)

const (
	bothClientID    = "both-client"
	bothSecret      = "both-client-secret"
	bothRedirectURI = "https://rp.example.com/cb"
)

const (
	mtClientID    = "mtls-client"
	mtSecret      = "mtls-client-secret"
	mtRedirectURI = "https://rp.example.com/cb"
)

const (
	chainClientID           = "dpop-chain-client"
	chainSecret             = "dpop-chain-client-secret"
	chainIntrospectEndpoint = "https://as.example.com/introspect"
)

const (
	parEndpoint    = "https://as.example.com/par"
	parRedirectURI = "https://rp.example.com/cb"
	parClientID    = "par-client"
	parSecret      = "par-client-secret"
)

const (
	rtClientID    = "refresh-client"
	rtSecret      = "refresh-client-secret"
	rtRedirectURI = "https://rp.example.com/cb"
)

const (
	attestationClientID    = "https://wallet.example"
	attestationIssuer      = "https://as.example.com"
	attestationRedirectURI = "https://wallet.example/cb"
)

const (
	grantManagementClientID     = "grant-client"
	grantManagementClientSecret = "grant-client-secret"
	grantManagementRedirectURI  = "https://client.example.com/cb"
)

const (
	testIntrospectedClientID  = "app"
	testIntrospectingClientID = "rs"
	testIntrospectionEndpoint = "https://as.example.com/introspect"
	testIntrospectionServed   = "https://rs-a.example.com"
	testIntrospectionElsewise = "https://rs-b.example.com"
)

const (
	sessionValidationTestCIBAClientID = "ciba"
	sessionValidationTestCIBASecret   = "foobar"
)

const (
	deviceOrderTestClientID = "device"
	deviceOrderTestSubject  = "peter"
	deviceOrderTestNonce    = "1234567890abcdef1234567890abcdef"
)

const (
	refreshSubjectClientID      = "refresh-subject-client"
	refreshSubjectClientSecret  = "foobarfoobarfoobarfoobarfoobar12"
	refreshSubjectAudience      = "https://api.example.com"
	refreshSubjectOtherAudience = "https://other.example.com"
	refreshSubjectResource      = "https://resource.example.com/api"
	refreshSubjectOtherResource = "https://resource.example.com/other"
)

const testSenderConstrainedSubject = "sender-constrained-subject"

const (
	txnComposeClientID    = "txn-compose-client"
	txnComposeSecret      = "txn-compose-secret"
	txnComposeTrustDomain = "trust-domain.example"
)

const fapiCIBATestErrPush = "FAPI-CIBA Profile Section 4.1.1: the push token delivery mode must not be supported"

var encryptedAccessTokenTestStores = []struct {
	name string
	new  func() encryptedAccessTokenTestStore
}{
	{name: "MemoryStore", new: func() encryptedAccessTokenTestStore { return storage.NewMemoryStore() }},
	{name: "HydratingMemoryStore", new: func() encryptedAccessTokenTestStore { return storage.NewHydratingMemoryStore() }},
}

var encryptedAccessTokenTestSessions = []struct {
	name string
	new  func() oauth2.Session
}{
	{name: "JWTSession", new: func() oauth2.Session { return newEncryptedAccessTokenTestJWTSession() }},
	{name: "EmbeddedOpenIDSession", new: func() oauth2.Session {
		session := &encryptedAccessTokenTestEmbeddedSession{
			DefaultSession: openid.NewDefaultSession(),
			JWTClaims:      &jwt.JWTClaims{Subject: "peter"},
		}

		session.Subject, session.Claims.Subject = "peter", "peter"
		session.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(time.Hour))

		return session
	}},
	{name: "RFC8693DefaultSession", new: func() oauth2.Session {
		session := rfc8693.NewDefaultSession()

		session.Subject, session.Claims.Subject = "peter", "peter"
		session.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(time.Hour))

		return session
	}},
}

var encryptedAccessTokenTestClients = []struct {
	name string
	new  func() oauth2.Client
}{
	{name: "PublicKey", new: newEncryptedAccessTokenTestPublicKeyClient},
	{name: "ClientSecret", new: func() oauth2.Client {
		return &oauth2.DefaultRegisteredClient{
			DefaultClient:                   &oauth2.DefaultClient{ID: "client", ClientSecret: oauth2.NewPlainTextClientSecret("foobarfoobarfoobarfoobarfoobarfoobar")},
			AccessTokenEncryptedResponseAlg: string(jose.A256KW),
			AccessTokenEncryptedResponseEnc: string(jose.A128GCM),
		}
	}},
}

var grantManagementClientKey = gen.MustRSAKey()

var grantManagementTestStores = []struct {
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

var sessionValidationTestStores = []struct {
	name string
	new  func() (store any, memory *storage.MemoryStore)
}{
	{
		name: "MemoryStore",
		new: func() (any, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return store, store
		},
	},
	{
		name: "HydratingMemoryStore",
		new: func() (any, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return store, store.MemoryStore
		},
	},
}

var deviceOrderTestStores = []struct {
	name    string
	new     func() (store any, memory *storage.MemoryStore)
	failing func(store any) any
}{
	{
		name: "MemoryStore",
		new: func() (any, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			store.Clients[deviceOrderTestClientID] = newDeviceOrderTestClient()

			return store, store
		},
		failing: func(store any) any {
			return &deviceOrderTestFailingMemoryStore{MemoryStore: store.(*storage.MemoryStore)}
		},
	},
	{
		name: "HydratingMemoryStore",
		new: func() (any, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			store.Clients[deviceOrderTestClientID] = newDeviceOrderTestClient()

			return store, store.MemoryStore
		},
		failing: func(store any) any {
			return &deviceOrderTestFailingHydratingMemoryStore{HydratingMemoryStore: store.(*storage.HydratingMemoryStore)}
		},
	},
	{
		name: "SerializingStore",
		new: func() (any, *storage.MemoryStore) {
			store := &deviceOrderTestSerializingStore{HydratingMemoryStore: storage.NewHydratingMemoryStore(), sessions: map[string][]byte{}}

			store.Clients[deviceOrderTestClientID] = newDeviceOrderTestClient()

			return store, store.MemoryStore
		},
		failing: func(store any) any {
			return &deviceOrderTestFailingSerializingStore{deviceOrderTestSerializingStore: store.(*deviceOrderTestSerializingStore)}
		},
	},
}

var attestationNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
