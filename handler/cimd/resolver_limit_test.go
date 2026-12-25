// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package cimd

import (
	"testing"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestResolverShouldRejectADocumentLargerThanTheClientPermits(t *testing.T) {
	env := newResolverEnv(t, func(config *Config) {
		config.HTTPClient = config.HTTPClient.Clone(resilient.WithMaxResponseBodySize(16))
	})

	_, err := env.resolver.fetch(t.Context(), env.server.URL+"/ok")

	require.Error(t, err)
	assert.ErrorIs(t, err, resilient.ErrBodyTooLarge)
	assert.Equal(t, oauth2.ErrInvalidClient.ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)
}
