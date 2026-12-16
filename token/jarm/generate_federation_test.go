// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jarm

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/token/jwt"
)

func TestEveryClientWrapperForwardsTheOpenIDFederationRegistrationType(t *testing.T) {
	const registration = "automatic"

	testCases := []struct {
		name       string
		registered any
		plain      any
	}{
		{"ShouldForwardThroughSignedResponseAlg", &signedResponseAlgClient{JARMClient: &federationJARMClient{}}, &signedResponseAlgClient{JARMClient: &markedJARMClient{}}},
	}

	names := make([]string, 0, len(testCases))

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, registration, jwt.OpenIDFederationRegistrationType(tc.registered))
			assert.False(t, jwt.IsClientIDMetadataDocumentClient(tc.registered))
			assert.Empty(t, jwt.OpenIDFederationRegistrationType(tc.plain))
		})

		names = append(names, reflect.TypeOf(tc.registered).Elem().Name())
	}

	assert.ElementsMatch(t, names, methodReceivers(t, "IsClientIDMetadataDocumentClient"))
	assert.ElementsMatch(t, names, methodReceivers(t, "GetOpenIDFederationRegistrationType"))
}

func methodReceivers(t *testing.T, method string) (receivers []string) {
	t.Helper()

	entries, err := os.ReadDir(".")
	require.NoError(t, err)

	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}

		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, parser.SkipObjectResolution)
		require.NoError(t, err)

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != method {
				continue
			}

			receiver := fn.Recv.List[0].Type

			if star, ok := receiver.(*ast.StarExpr); ok {
				receiver = star.X
			}

			name, ok := receiver.(*ast.Ident)
			require.True(t, ok, entry.Name())

			receivers = append(receivers, name.Name)
		}
	}

	return receivers
}

type federationJARMClient struct {
	jwt.JARMClient
}

func (c *federationJARMClient) GetOpenIDFederationRegistrationType() string { return "automatic" }
