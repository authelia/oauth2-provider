// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportBoundary(t *testing.T) {
	const module = "authelia.com/provider/oauth2"

	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", module+"/federation").Output()
	require.NoError(t, err)

	deps := strings.Fields(string(out))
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

func TestImportBoundaryOfFixture(t *testing.T) {
	const (
		module  = "authelia.com/provider/oauth2"
		fixture = module + "/federation/federationtest"
	)

	out, err := exec.CommandContext(t.Context(), "go", "list", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", module+"/...").Output()
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.Greater(t, len(lines), 10)

	packages := make([]string, 0, len(lines))

	for _, line := range lines {
		fields := strings.Fields(line)

		packages = append(packages, fields[0])

		assert.NotContains(t, fields[1:], fixture, "%s imports the fixture outside its tests", fields[0])
	}

	assert.Contains(t, packages, fixture)
	assert.Contains(t, packages, module)
}
