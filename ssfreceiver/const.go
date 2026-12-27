// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"crypto/sha256"
	"time"
)

const (
	// StreamRecordPending is the StreamRecord State of a record stored before the Transmitter created the stream, so
	// its StreamID may not be known yet.
	StreamRecordPending = "pending"

	// StreamRecordActive is the StreamRecord State of a record of a stream the Transmitter created.
	StreamRecordActive = "active"
)

// The member names of a Complex Subject.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-3.3
const (
	subjectMemberUser        = "user"
	subjectMemberDevice      = "device"
	subjectMemberSession     = "session"
	subjectMemberApplication = "application"
	subjectMemberTenant      = "tenant"
	subjectMemberOrgUnit     = "org_unit"
	subjectMemberGroup       = "group"
)

// The 'err' values of a SetError.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2.4
const (
	SetErrorInvalidRequest       = "invalid_request"
	SetErrorInvalidKey           = "invalid_key"
	SetErrorInvalidIssuer        = "invalid_issuer"
	SetErrorInvalidAudience      = "invalid_audience"
	SetErrorAuthenticationFailed = "authentication_failed"
	SetErrorAccessDenied         = "access_denied"
)

// SetErrorInvalidState is the 'err' value of a SetError for a verification event whose 'state' is not the requested
// one.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.4.1
const SetErrorInvalidState = "invalid_state"

// interoperabilityProfileKeyBits is the least size of the RSA key that signs a SET under the CAEP Interoperability
// Profile.
//
// See: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html#section-2.6
// MISS ASVS v5.0.0-11.2.3: Cryptography needs at least 128 bits of security. The CAEP Interoperability Profile, which
// is opt-in, accepts RSA keys from 2048 bits, which give 112. 3072 bits would be needed.
const interoperabilityProfileKeyBits = 2048

const (
	// DefaultMetadataTTL is how long Transmitter Configuration Metadata is cached when Config.MetadataTTL is not
	// positive.
	DefaultMetadataTTL = time.Hour

	// ASVS v5.0.0-15.2.2: Resource use is limited. At most this many issuers have cached metadata.
	maxCachedIssuers = 256
)

// DefaultLongPollTimeout bounds a poll request which waits for a SET when Config.LongPollTimeout is not positive.
//
// See: https://www.rfc-editor.org/rfc/rfc8936#section-2.2
const DefaultLongPollTimeout = 5 * time.Minute

// DefaultMaxPollSets is the most SETs of one poll response which are processed when Config.MaxPollSets is not positive.
// ASVS v5.0.0-15.2.2: Resource use is limited. A poll response is processed up to this many SETs.
const DefaultMaxPollSets = 100

const (
	pollMemberSets          = "sets"
	pollMemberMoreAvailable = "moreAvailable"

	// pollContentLanguage is the language of the description of every SetError.
	pollContentLanguage = "en"
)

const (
	// DefaultPollInterval is the wait after a poll response without a SET when Poller.Interval is not positive.
	DefaultPollInterval = time.Second

	// DefaultPollBackoffMin is the first delay after a failure when PollBackoff.Min is not positive.
	DefaultPollBackoffMin = time.Second

	// DefaultPollBackoffMax is the most the delay after a failure doubles to when PollBackoff.Max is not positive.
	DefaultPollBackoffMax = 5 * time.Minute

	// pollUnheldEnds is how many long polls in a row may end with a 504 which was not held before each one after
	// them is a failure.
	pollUnheldEnds = 3

	// pollHeld is the least time a request is held for its 504 to be the end of a long poll, when the Interval is
	// not shorter.
	pollHeld = time.Second
)

const (
	// DefaultMaxRequestBytes limits the body of a push delivery request when Config.MaxRequestBytes is not positive.
	// ASVS v5.0.0-15.2.2: Resource use is limited. A push delivery is read up to this many bytes.
	DefaultMaxRequestBytes = 1 << 20

	mediaTypeSET  = "application/secevent+jwt"
	mediaTypeJSON = "application/json"
)

// DefaultRelayMarkerRetention is how long a relayed event is remembered when Relay.MarkerRetention is not positive.
const DefaultRelayMarkerRetention = 30 * 24 * time.Hour

// relayTransactionKeyBytes is the minimum length of the Relay.TransactionKey, the output length of HMAC-SHA-256.
//
// See: https://www.rfc-editor.org/rfc/rfc2104#section-3
// ASVS v5.0.0-11.2.3: Cryptography needs at least 128 bits of security. The HMAC-SHA-256 key has at least 256 bits.
const relayTransactionKeyBytes = sha256.Size

// relayIdentifierJTI is the first part of the keyed digest of a 'jti', which no keyed digest of a 'txn' has.
const relayIdentifierJTI = "jti"

const (
	streamMemberStreamID                = "stream_id"
	streamMemberIssuer                  = "iss"
	streamMemberAudience                = "aud"
	streamMemberEventsSupported         = "events_supported"
	streamMemberEventsRequested         = "events_requested"
	streamMemberEventsDelivered         = "events_delivered"
	streamMemberDelivery                = "delivery"
	streamMemberMinVerificationInterval = "min_verification_interval"
	streamMemberDescription             = "description"
	streamMemberInactivityTimeout       = "inactivity_timeout"
	streamMemberMethod                  = "method"
	streamMemberEndpointURL             = "endpoint_url"
)

const (
	streamMemberStatus = "status"
	streamMemberReason = "reason"
)

// verificationStateBytes is the number of random bytes of a verification 'state'.
// ASVS v5.0.0-11.5.1: Values which must not be guessed have at least 128 bits of entropy. The verification 'state' has
// 256.
const verificationStateBytes = 32

const (
	// DefaultTokenRetention is how long the 'jti' of a received SET is remembered when Config.TokenRetention is not
	// positive, and the oldest 'iat' accepted when Config.MaxTokenAge is zero and Config.TokenRetention is not
	// positive.
	DefaultTokenRetention = 30 * 24 * time.Hour

	// DefaultMaxTokenAhead is the furthest ahead of the clock of the Receiver an 'iat' is accepted when
	// Config.MaxTokenAhead is zero.
	DefaultMaxTokenAhead = 365 * 24 * time.Hour
)
