// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"net/http"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

const testSignedJWKS = testRP + "/jwks.jose"

var explicitStores = map[string]func() oauth2.Storage{
	"Memory":          func() oauth2.Storage { return storage.NewMemoryStore() },
	"HydratingMemory": func() oauth2.Storage { return storage.NewHydratingMemoryStore() },
}

const (
	testTailored = testRP + "/tailored"
	testEndpoint = testOP + "/federation/register"
)

// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A.2
const testVisible = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"

const (
	testNext  = testRP + "/next"
	testOther = testRP + "/other"
)

const (
	testHostA  = "a.example"
	testHostB  = "b.example"
	testHostIM = "im.example"
	testHostOP = "op.example"
	testHostRP = "rp.example"

	testA  = "https://" + testHostA
	testB  = "https://" + testHostB
	testIM = "https://" + testHostIM
	testOP = "https://" + testHostOP
	testRP = "https://" + testHostRP

	testCallback = testRP + "/callback"
	testStranger = "https://stranger.example"

	testMarkType = "https://marks.example/certified"
)

const (
	testHostLeaf     = "leaf.example"
	testHostDocument = "client.example"

	testLeaf     = "https://" + testHostLeaf
	testAttacker = "https://attacker.example/callback"

	testDocument         = "https://" + testHostDocument + "/client"
	testDocumentCallback = "https://" + testHostDocument + "/callback"
)

var testLocations = []struct {
	name  string
	serve http.HandlerFunc
	final bool
	valid bool
}{
	{"WhichPublishesNothing", http.NotFound, true, true},
	{"WhichRefuses", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusForbidden) }, false, true},
	{"WhichDoesNotAnswer", testAbort, false, true},
	{"WhichAnswersWithAnotherMediaType", func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("<html></html>")) }, true, true},
	{"WhichAnswersWithGarbage", func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }, true, false},
}

var documentConfigs = []struct {
	name    string
	mutate  func(e *testEnv)
	applies bool
}{
	{"WithoutAResolver", func(e *testEnv) { e.provider.ClientIDMetadataDocumentResolver = nil }, false},
	{"ForAnotherDomain", func(e *testEnv) {
		e.provider.ClientIDMetadataDocumentAllowedDomainSuffixes = []string{"other.example"}
	}, false},
	{"ForTheDomain", func(e *testEnv) {
		e.provider.ClientIDMetadataDocumentAllowedDomainSuffixes = []string{testHostDocument}
	}, true},
	{"WhenItIsNotKnown", func(e *testEnv) { e.resolver.config.RegistrationTypes = testTypes{} }, true},
}

var endedKeys = []struct {
	name   string
	before func(t *testing.T, e *testEnv)
	after  time.Duration
	known  bool
}{
	{"ShouldConfirmWithTheKeyOfARegistrationWhichExpiredLessThanADayAgo", beforeOldRegistration, time.Minute + evidenceLifespan - time.Second, true},
	{"ShouldNotConfirmWithTheKeyOfARegistrationWhichExpiredADayAgo", beforeOldRegistration, time.Minute + evidenceLifespan, false},
	{"ShouldConfirmWithAKeyWhichDidNotExpire", beforeKeyExpires, time.Hour - time.Second, true},
	{"ShouldNotConfirmWithAKeyWhichExpired", beforeKeyExpires, time.Hour, false},
}
