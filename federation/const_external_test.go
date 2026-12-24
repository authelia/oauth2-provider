// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"authelia.com/provider/oauth2/federation"
)

const (
	testEndpointID     = "https://endpoint.example"
	testEndpointHost   = "endpoint.example"
	testEndpointURL    = "https://endpoint.example/federation"
	testClientID       = "https://client.example"
	testOtherHost      = "other.example"
	testAssertionType  = "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
	testMarkTypeQuery  = "https%3A%2F%2Fta.example%2Fmarks%2Fa+b%26c%3Dd"
	testMarkTypeValue  = "https://ta.example/marks/a b&c=d"
	testStatusHost     = "status.tmi.example"
	testStatusEndpoint = "https://status.tmi.example/status?tenant=a"
	testRemoteText     = "REMOTE-TEXT"
)

var testEndpointNames = []string{
	federation.MetadataFetchEndpoint, federation.MetadataListEndpoint, federation.MetadataResolveEndpoint,
	federation.MetadataTrustMarkStatusEndpoint, federation.MetadataTrustMarkListEndpoint,
	federation.MetadataTrustMarkEndpoint, federation.MetadataHistoricalKeysEndpoint,
}

const (
	testAnchorID       = "https://ta.example"
	testIntermediateID = "https://im.example"
	testLeafID         = "https://rp.example"
	testAnchorHost     = "ta.example"
	testIntermediate   = "im.example"
	testLeafHost       = "rp.example"
	testEvilID         = "https://evil.example"
	testEvilHost       = "evil.example"
)

const (
	testProviderID = "https://op.example"
	testCritical   = "x_federation"
)

const (
	testMarkIssuerID   = "https://tmi.example"
	testMarkIssuerHost = "tmi.example"
	testMarkOwnerID    = "https://tmo.example"
	testMarkListed     = "https://ta.example/marks/listed"
	testMarkOpen       = "https://ta.example/marks/open"
	testMarkUnlisted   = "https://ta.example/marks/unlisted"
	testMarkOwned      = "https://ta.example/marks/owned"
	testMarkFigure20   = "https://mushrooms.federation.example.com/openid_relying_party/private/under-age"
)
