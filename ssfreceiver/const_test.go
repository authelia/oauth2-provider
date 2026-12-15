// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver_test

import (
	"errors"
	"sync"
	"time"

	"authelia.com/provider/oauth2/internal/gen"
)

const (
	testPollPath  = "/poll"
	testPollToken = "cG9sbC1hY2Nlc3MtdG9rZW4"
)

const (
	testPollerInterval   = 7 * time.Second
	testPollerBackoffMin = time.Second
	testPollerBackoffMax = 8 * time.Second
)

const (
	testStreamID   = "stream-1"
	testPushSecret = "Bearer cHVzaC1zZWNyZXQ"
)

const (
	testRelayIssuerURL    = "https://as.example.com"
	testRelayOriginIssuer = "https://idp.example.com"
	testRelayOriginJTI    = "origin-jti-1"
	testRelayTxn          = "txn-upstream-1"
	testRelayPrincipal    = "user-1"
	testRelayStreamA      = "stream-a"
	testRelayStreamB      = "stream-b"
	testRelayClientA      = "rx-a"
	testRelayClientB      = "rx-b"
	testRelayClientEnc    = "rx-enc"
	testRelayKeyID        = "as-sig-1"
	testRelayReceived     = "eyJ.received.token"
)

const testAudienceUpstream = "https://as.example.com/ssf/receiver"

const (
	testIssuer      = "https://tx.example.com"
	testOtherIssuer = "https://other.example.com"
	testPushURL     = "https://rx.example.com/push/1"
)

const testEmailSubjectJSON = `{"format":"email","email":"example.user@example.com"}`

const (
	testStreamToken    = "c3RyZWFtLXRva2Vu"
	testStreamAudience = "https://rx.example.com"
	testStreamsPath    = "/streams"
	testStatusPath     = "/status"
	testVerifyPath     = "/verify"
	testAddPath        = "/subjects:add"
	testRemovePath     = "/subjects:remove"
	testEventType2     = "urn:example:secevent:events:type_2"
	testEventType3     = "urn:example:secevent:events:type_3"
	testEventType4     = "urn:example:secevent:events:type_4"
)

const (
	testOtherPushURL    = "https://rx.example.com/push/2"
	testOtherPushSecret = "Bearer bmV3LXB1c2gtc2VjcmV0"
)

var (
	testRelayIssuerKey = sync.OnceValue(gen.MustRSAKey)
	testRelayClientKey = sync.OnceValue(gen.MustRSAKey)
)

var errTestRelay = errors.New("test relay failure")
