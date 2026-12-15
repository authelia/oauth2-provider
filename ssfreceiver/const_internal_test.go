// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"crypto/rand"
	"crypto/rsa"
	"sync"

	"authelia.com/provider/oauth2/internal/gen"
)

const testUnknownType = "https://events.example.com/unknown"

const testWellKnown = "/.well-known/ssf-configuration"

const testPollPath = "/poll"

const (
	testProfileKID      = "rsa-2048"
	testProfileSmallKID = "rsa-1024"
)

const (
	testPushSecret        = "Bearer cHVzaC1zZWNyZXQ"
	testPendingPushSecret = "Bearer cGVuZGluZy1zZWNyZXQ"
	testPushURL           = "https://rp.example.com/ssf/push/s1"
)

const riscSessionsRevoked = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"

const (
	testAudience      = "https://rp.example.com"
	testSignatureKID  = "sig-1"
	testEncryptionKID = "enc-1"
	testAgreementKID  = "enc-2"
	testJTI           = "jti-756E69717565"
	testTypeSET       = "secevent+jwt"
)

const (
	testTransmitterToken = "c2VjcmV0LWFjY2Vzcy10b2tlbg"
	testTransmitterPath  = "/streams"
)

var (
	testProfileKey = sync.OnceValue(gen.MustRSAKey)

	testProfileSmallKey = sync.OnceValue(func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			panic(err)
		}

		return key
	})
)

var (
	testEncryptionKey = sync.OnceValue(gen.MustRSAKey)
	testAgreementKey  = sync.OnceValue(gen.MustES256Key)
)
