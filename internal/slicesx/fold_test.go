// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package slicesx

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainsFold(t *testing.T) {
	assert.True(t, ContainsFold([]string{"foo", "bar"}, "bar"))
	assert.True(t, ContainsFold([]string{"foo", "bar"}, "BAR"))
	assert.True(t, ContainsFold([]string{"fOo"}, "FoO"))
	assert.False(t, ContainsFold([]string{"foo", "bar"}, "baz"))
	assert.False(t, ContainsFold([]string{"foobar"}, "foo"))
	assert.False(t, ContainsFold([]string{}, "foo"))
	assert.False(t, ContainsFold(nil, ""))
}
