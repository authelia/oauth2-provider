// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOnce(t *testing.T) {
	known, late := errors.New("known"), errors.New("late")

	full := func(t *testing.T) (e *Entity, reports *[]error) {
		reports = &[]error{}

		e = &Entity{config: Config{OnError: func(_ context.Context, err error) { *reports = append(*reports, err) }}}

		e.once(t.Context(), known)
		e.reported.Store(reportedLimit)

		return e, reports
	}

	t.Run("ShouldNotReportAgainACauseWhichIsKeptAtTheLimit", func(t *testing.T) {
		e, reports := full(t)

		e.once(t.Context(), known)

		assert.Len(t, *reports, 1)
	})

	t.Run("ShouldReportEveryTimeACauseWhichIsNotKeptAtTheLimit", func(t *testing.T) {
		e, reports := full(t)

		e.once(t.Context(), late)
		e.once(t.Context(), late)

		assert.Len(t, *reports, 3)
		assert.ErrorIs(t, (*reports)[2], late)
	})

	t.Run("ShouldReportAgainACauseWhichWasRepaired", func(t *testing.T) {
		e, reports := full(t)

		e.repaired(known)
		e.once(t.Context(), known)
		e.once(t.Context(), known)

		assert.Len(t, *reports, 2)
		assert.Equal(t, int64(reportedLimit), e.reported.Load())
	})

	t.Run("ShouldKeepNoMoreThanTheLimitOfCausesAtOnce", func(t *testing.T) {
		e := &Entity{}

		e.reported.Store(reportedLimit - 1)

		var wg sync.WaitGroup

		for i := range 64 {
			wg.Go(func() { e.once(t.Context(), fmt.Errorf("cause %d", i)) })
		}

		wg.Wait()

		kept := 0

		e.reports.Range(func(_, _ any) bool {
			kept++

			return true
		})

		assert.Equal(t, 1, kept)
		assert.Equal(t, int64(reportedLimit), e.reported.Load())
	})
}
