// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/oauth2/internal/reflection"
)

// Check evaluates the status claim of a Referenced Token which passed every other validation, and returns the status
// value and whether it was determined. A claim without a status_list member is not checked. An invalid reference is
// ErrInvalidReference and no opt-in applies to it. A nil checker is ErrUnchecked unless allowUnchecked. A checker
// error is ErrUnresolved wrapping the cause unless allowUnresolved; an index outside the Status List is never
// accepted. A status value outside accepted is ErrNotAccepted; an empty accepted permits StatusValid only. Section
// 8.3.
func Check(ctx context.Context, checker Checker, status map[string]any, allowUnchecked, allowUnresolved bool, accepted []uint8) (value uint8, checked bool, err error) {
	reference, err := ParseReference(status)

	switch {
	case err != nil:
		return 0, false, err
	case reference == nil:
		return 0, false, nil
	case reflection.IsNil(checker):
		// ASVS v5.0.0-16.5.3: Fail closed. A status which is not checked is an error, unless AllowUncheckedStatus is
		// set, which is not the default.
		if allowUnchecked {
			return 0, false, nil
		}

		return 0, false, ErrUnchecked
	}

	if value, err = checker.CheckStatus(ctx, reference); err != nil {
		// Section 8.3 step 6.
		// ASVS v5.0.0-16.5.3: Fail closed. A status which cannot be determined is an error, unless
		// AllowUnresolvedStatus is set, which is not the default. An index outside of the list is always an error.
		if allowUnresolved && !errors.Is(err, ErrIndexOutOfBounds) {
			return 0, false, nil
		}

		return 0, false, fmt.Errorf("%w: %w", ErrUnresolved, err)
	}

	if len(accepted) == 0 {
		accepted = []uint8{StatusValid}
	}

	// Section 7.
	// ASVS v5.0.0-2.2.1: The status is validated against an allowlist, which has only the valid status by default.
	if !slices.Contains(accepted, value) {
		return 0, false, fmt.Errorf("%w: status 0x%02x", ErrNotAccepted, value)
	}

	return value, true, nil
}
