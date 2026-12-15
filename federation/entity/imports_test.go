// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportBoundary(t *testing.T) {
	const module = "authelia.com/provider/oauth2"

	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", module+"/federation/entity").Output()
	require.NoError(t, err)

	deps := strings.Fields(string(out))
	require.Contains(t, deps, module+"/federation/entity")
	require.Contains(t, deps, module+"/federation")

	for _, dep := range deps {
		assert.NotEqual(t, module, dep)
		assert.NotEqual(t, module+"/federation/federationtest", dep)

		for _, refused := range []string{module + "/handler", module + "/compose", module + "/storage"} {
			assert.NotEqual(t, refused, dep)
			assert.False(t, strings.HasPrefix(dep, refused+"/"), "%s is imported", dep)
		}
	}
}
