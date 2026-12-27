// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"

	"authelia.com/provider/oauth2/token/statuslist"
)

// CheckAttestationStatus evaluates the Status List entry the status claim of a Wallet Attestation or key attestation
// references, once every other check of the attestation passed. Only statuslist.StatusValid is accepted. A status
// claim without a status_list member is ignored. A nil checker fails unless allowUnchecked, a status that cannot be
// determined fails unless allowUnresolved, and an index outside the Status List or an invalid reference always fails.
// The error text may contain the status URI and is for debug output only.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.3
func CheckAttestationStatus(ctx context.Context, checker statuslist.Checker, status map[string]any, allowUnchecked, allowUnresolved bool) (err error) {
	// ASVS v5.0.0-16.5.3: Validation must fail closed. A status which can not be checked or resolved is refused unless
	// the caller allows it.
	_, _, err = statuslist.Check(ctx, checker, status, allowUnchecked, allowUnresolved, nil)

	return err
}
