// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"time"

	"authelia.com/provider/oauth2/internal/consts"
)

const defaultAuthorizationGrantLifespan = 5 * time.Minute

const (
	tokenRoleSubject tokenRole = iota
	tokenRoleActor
)

const (
	defaultTxnTokenWindow         = 5 * time.Minute
	defaultTxnTokenMaxChainLength = 8
)

// maxUnsignedExpiry is the last second of the year 9999, well inside the range of a [time.Time].
const maxUnsignedExpiry = 253402300799

var txnTokenProtectedClaims = []string{
	consts.ClaimTransaction,
	consts.ClaimAudience,
	consts.ClaimIssuedAt,
	consts.ClaimExpirationTime,
	consts.ClaimRequestingWorkload,
	consts.ClaimRequestingWorkloadChain,
	consts.ClaimIssuer,
	consts.ClaimActor,
	consts.ClaimConfirmation,
	consts.ClaimAuthorizedActor,
}
