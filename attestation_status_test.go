// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/statuslist"
)

func TestCheckAttestationStatus(t *testing.T) {
	reference := map[string]any{"status_list": map[string]any{"idx": 5, "uri": attestationTestStatusURI}}
	errCause := errors.New("status provider unavailable")

	testCases := []struct {
		name            string
		checker         *attestationTestStatusChecker
		status          map[string]any
		allowUnchecked  bool
		allowUnresolved bool
		errs            []error
	}{
		{name: "ShouldPassValid", checker: &attestationTestStatusChecker{}, status: reference},
		{name: "ShouldFailInvalid", checker: &attestationTestStatusChecker{status: statuslist.StatusInvalid}, status: reference, errs: []error{statuslist.ErrNotAccepted}},
		{name: "ShouldFailSuspended", checker: &attestationTestStatusChecker{status: statuslist.StatusSuspended}, status: reference, errs: []error{statuslist.ErrNotAccepted}},
		{name: "ShouldFailUnchecked", status: reference, errs: []error{statuslist.ErrUnchecked}},
		{name: "ShouldPassUncheckedWithOptIn", status: reference, allowUnchecked: true},
		{name: "ShouldFailUnresolved", checker: &attestationTestStatusChecker{err: errCause}, status: reference, errs: []error{statuslist.ErrUnresolved, errCause}},
		{name: "ShouldPassUnresolvedWithOptIn", checker: &attestationTestStatusChecker{err: errCause}, status: reference, allowUnresolved: true},
		{name: "ShouldFailOutOfBoundsWithOptIn", checker: &attestationTestStatusChecker{err: statuslist.ErrIndexOutOfBounds}, status: reference, allowUnresolved: true, errs: []error{statuslist.ErrUnresolved, statuslist.ErrIndexOutOfBounds}},
		{name: "ShouldPassWithoutStatusList", status: map[string]any{"other": map[string]any{}}},
		{name: "ShouldPassWithoutStatus"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var checker statuslist.Checker

			if tc.checker != nil {
				checker = tc.checker
			}

			err := CheckAttestationStatus(t.Context(), checker, tc.status, tc.allowUnchecked, tc.allowUnresolved)

			if len(tc.errs) == 0 {
				assert.NoError(t, err)

				return
			}

			for _, expected := range tc.errs {
				assert.ErrorIs(t, err, expected)
			}
		})
	}
}
