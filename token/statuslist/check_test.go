// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	reference := map[string]any{"status_list": map[string]any{"idx": 7, "uri": testURI}}
	errCause := errors.New("status provider unavailable")

	testCases := []struct {
		name            string
		checker         *testChecker
		nilChecker      bool
		status          map[string]any
		allowUnchecked  bool
		allowUnresolved bool
		accepted        []uint8
		value           uint8
		checked         bool
		calls           int
		errs            []error
	}{
		{name: "ShouldAcceptValid", checker: &testChecker{}, status: reference, checked: true, calls: 1},
		{name: "ShouldRejectInvalid", checker: &testChecker{status: StatusInvalid}, status: reference, calls: 1, errs: []error{ErrNotAccepted}},
		{name: "ShouldRejectSuspended", checker: &testChecker{status: StatusSuspended}, status: reference, calls: 1, errs: []error{ErrNotAccepted}},
		{name: "ShouldAcceptListedStatus", checker: &testChecker{status: StatusSuspended}, status: reference, accepted: []uint8{StatusValid, StatusSuspended}, value: StatusSuspended, checked: true, calls: 1},
		{name: "ShouldRejectUnlistedValid", checker: &testChecker{}, status: reference, accepted: []uint8{StatusSuspended}, calls: 1, errs: []error{ErrNotAccepted}},
		{name: "ShouldSkipWithoutStatus", checker: &testChecker{}},
		{name: "ShouldSkipWithoutStatusList", checker: &testChecker{}, status: map[string]any{"other": map[string]any{}}},
		{name: "ShouldSkipWithoutStatusAndChecker", nilChecker: true},
		{name: "ShouldRejectUnchecked", nilChecker: true, status: reference, errs: []error{ErrUnchecked}},
		{name: "ShouldAllowUnchecked", nilChecker: true, status: reference, allowUnchecked: true},
		{name: "ShouldRejectUncheckedWithATypedNilChecker", status: reference, errs: []error{ErrUnchecked}},
		{name: "ShouldAllowUncheckedWithATypedNilChecker", status: reference, allowUnchecked: true},
		{name: "ShouldRejectUnresolved", checker: &testChecker{err: errCause}, status: reference, calls: 1, errs: []error{ErrUnresolved, errCause}},
		{name: "ShouldAllowUnresolved", checker: &testChecker{err: errCause}, status: reference, allowUnresolved: true, calls: 1},
		{name: "ShouldRejectOutOfBounds", checker: &testChecker{err: fmt.Errorf("wrapped: %w", ErrIndexOutOfBounds)}, status: reference, allowUnchecked: true, allowUnresolved: true, calls: 1, errs: []error{ErrUnresolved, ErrIndexOutOfBounds}},
		{name: "ShouldRejectNegativeIndex", nilChecker: true, status: map[string]any{"status_list": map[string]any{"idx": -1, "uri": testURI}}, allowUnchecked: true, allowUnresolved: true, errs: []error{ErrInvalidReference}},
		{name: "ShouldRejectMissingURI", checker: &testChecker{}, status: map[string]any{"status_list": map[string]any{"idx": 1}}, allowUnchecked: true, allowUnresolved: true, errs: []error{ErrInvalidReference}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var checker Checker

			if !tc.nilChecker {
				checker = tc.checker
			}

			value, checked, err := Check(t.Context(), checker, tc.status, tc.allowUnchecked, tc.allowUnresolved, tc.accepted)

			if tc.checker != nil {
				assert.Equal(t, tc.calls, len(tc.checker.references))
			}

			if len(tc.errs) != 0 {
				for _, expected := range tc.errs {
					assert.ErrorIs(t, err, expected)
				}

				assert.False(t, checked)
				assert.Zero(t, value)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.checked, checked)
			assert.Equal(t, tc.value, value)

			if tc.calls != 0 {
				assert.Equal(t, &Reference{URI: testURI, Index: 7}, tc.checker.references[0])
			}
		})
	}
}
