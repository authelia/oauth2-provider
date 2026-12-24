// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"errors"
	"sync"
	"time"

	"authelia.com/provider/oauth2/federation"
)

const (
	testServerID      = "https://server.example"
	testServerHost    = "server.example"
	testSubordinateID = "https://sub.example"
	testAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	testAuthFailed    = "The client authentication of the request failed."
)

const (
	testFails = iota + 1
	testPanics
	testIgnores
	testWaits
)

const (
	testAnchorID       = "https://ta.example"
	testIntermediateID = "https://int.example"
	testLeafID         = "https://rp.example"
	testOtherID        = "https://other.example"
	testIssuerID       = "https://tmi.example"
	testMarkType       = "https://ta.example/marks/member"
	testOtherMarkType  = "https://ta.example/marks/other"
	testCause          = "SECRET-CAUSE"

	testBuildTimeout = 10 * time.Second
	testRetryDelay   = 5 * time.Second
)

var testSigners = struct {
	sync.Mutex
	signers map[testSignerKey]federation.Signer
}{signers: map[testSignerKey]federation.Signer{}}

const (
	testSecondIntermediateID = "https://int2.example"
	testDeepLeafID           = "https://deep.example"
	testOperatorName         = "test_check"
	testExtraClaim           = "https://ta.example/claims/tier"
)

const (
	testHistoricalPath = "/historical"
	testSignedPath     = "/jwks.jose"
	testJWKSetType     = "application/jwk-set+jwt"
)

const (
	testProviderID = "https://op.example"
	testBothID     = "https://both.example"
)

const (
	testResolverID     = "https://resolver.example"
	testSecondAnchorID = "https://ta2.example"
	testDualID         = "https://dual.example"
	testConflictID     = "https://conflict.example"
	testOrphanID       = "https://orphan.example"
	testAbsentID       = "https://absent.example"
	testUnlistedType   = "https://ta.example/marks/unlisted"

	testIssuerHost = "tmi.example"
	testLeafHost   = "rp.example"
)

const (
	testOwnerID        = "https://tmo.example"
	testOwnedMarkType  = "https://ta.example/marks/owned"
	testTypedMarkType  = "https://ta.example/marks/typed"
	testShortMarkType  = "https://ta.example/marks/short"
	testUnknownType    = "https://ta.example/marks/unknown"
	testMarkHeaderType = "member-trust-mark+jwt"
	testLogoURI        = "https://tmi.example/logo.svg"
	testReference      = "https://tmi.example/member"
)

var errTestFault = errors.New(testCause)
