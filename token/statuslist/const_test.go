// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"errors"
	"time"
)

const (
	testURI            = "https://example.com/statuslists/1"
	testFixtures       = "../../test/fixtures/draft-ietf-oauth-status-list"
	testURIOther       = "https://example.com/statuslists/2"
	testAggregationURI = "https://example.com/statuslists"
)

var errTestRead = errors.New("read failed")

var testNow = time.Date(2026, time.December, 20, 0, 0, 0, 0, time.UTC)
