// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"errors"
	"time"

	"authelia.com/provider/oauth2/federationclient"
)

const (
	testModule  = "authelia.com/provider/oauth2"
	testPackage = testModule + "/federationclient"
)

const (
	testClientID       = "https://rp.example"
	testProviderID     = "https://op.example"
	testProviderHost   = "op.example"
	testIntermediateID = "https://im.example"
	testAnchorID       = "https://ta.example"
	testOtherAnchorID  = "https://tb.example"
	testThirdAnchorID  = "https://tc.example"
	testEvilID         = "https://evil.example"

	testMemoryLifespan = 30 * time.Second
)

var errTest = errors.New("the storage is not available")

const (
	testRegistrationHost     = "register.example"
	testRegistrationEndpoint = "https://register.example/federation"
	testAssignedID           = "m3GyHw"
	testSecret               = "cb44eed577f3b5edf3e08362d47a0dc44630b3dc6ea99f7a79205"
	testAccessToken          = "this-is-the-registration-access-token"
)

const testProtocolKeyID = "protocol"

var testSigned = map[string]func(ctx context.Context, client *federationclient.Client, provider *federationclient.Provider) (compact string, err error){
	"RequestObject": func(ctx context.Context, client *federationclient.Client, provider *federationclient.Provider) (compact string, err error) {
		return client.RequestObject(ctx, provider, federationclient.RequestObjectOptions{})
	},
	"ClientAssertion": func(ctx context.Context, client *federationclient.Client, provider *federationclient.Provider) (compact string, err error) {
		return client.ClientAssertion(ctx, provider, federationclient.ClientAssertionOptions{})
	},
}

const testEndpointHost = "as.example"
