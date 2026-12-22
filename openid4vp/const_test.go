// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"time"
)

const (
	testFederationAnchor       = "https://ta.example.com"
	testFederationOtherAnchor  = "https://other-ta.example.com"
	testFederationIntermediate = "https://intermediate.example.com"
	testFederationIssuer       = "https://issuer.example.com"
	testFederationVerifier     = "https://verifier.example.com"
)

const (
	testPIDType   = "urn:eudi:pid:1"
	testStatusURI = "https://status.example.com/statuslists/1"
)

const (
	specExampleResponse = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOEdDTSIsImtpZCI6ImFjIiwiZXBrIjp7Imt0eSI6IkVDIiwieCI6Im5ubVZwbTNWM2piaGNhZlFhUkJrU1ZOSGx3Wkh3dC05ck9wSnVmeVlJdWsiLCJ5IjoicjRmakRxd0p5czlxVU9QLV9iM21SNVNaRy0tQ3dPMm1pYzVWU05UWU45ZyIsImNydiI6IlAtMjU2In19..uAYcHRUSSn2X0WPX.yVzlGSYG4qbg0bq18JcUiDRw56yVnbKR8E7S7YlEtzT00RqE3Pw5oTpUG3hdLN4taHZ9gC1kwak8JOnJgQ.1wR024_3-qtAlx1oFIUpQQ"
	specExampleKey      = `{"kty":"EC","kid":"ac","use":"enc","crv":"P-256","alg":"ECDH-ES","x":"YO4epjifD-KWeq1sL2tNmm36BhXnkJ0He-WqMYrp9Fk","y":"Hekpm0zfK7C-YccH5iBjcIXgf6YdUvNUac_0At55Okk","d":"Et-3ce0omz8_TuZ96Df9lp0GAaaDoUnDe6X-CRO7Aww"}`
	specExamplePayload  = `{"vp_token":{"example_credential_id":["eyJhb...YMetA"]}}`
	invalidRequestBody  = `{"error":"invalid_request"}`
	contentTypeForm     = "application/x-www-form-urlencoded"
)

var testNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
