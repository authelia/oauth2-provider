// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package reflection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsNil(t *testing.T) {
	type example struct{}

	var (
		typed    *example
		iface    any = typed
		m        map[string]string
		nonempty = &example{}
	)

	testCases := []struct {
		name     string
		have     any
		expected bool
	}{
		{"ShouldBeNilForNil", nil, true},
		{"ShouldBeNilForATypedNilPointer", typed, true},
		{"ShouldBeNilForAnInterfaceWithATypedNilPointer", iface, true},
		{"ShouldBeNilForANilMap", m, true},
		{"ShouldNotBeNilForAPointer", nonempty, false},
		{"ShouldNotBeNilForAStruct", example{}, false},
		{"ShouldNotBeNilForAnInt", 1, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsNil(tc.have))
		})
	}
}
