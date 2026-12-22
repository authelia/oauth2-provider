// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"cmp"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testModule  = "authelia.com/provider/oauth2"
	testPackage = testModule + "/federationclient"
)

func TestImportBoundary(t *testing.T) {
	t.Run("ShouldImportNothingOfTheProvider", func(t *testing.T) {
		deps := testDependencies(t, os.DirFS(".."), "federationclient", "addressguard")

		require.Contains(t, deps, testPackage)
		assert.Contains(t, deps, testModule+"/clock")
		assert.Contains(t, deps, testModule+"/federation")
		assert.Contains(t, deps, testModule+"/token/jwt")
		assert.Empty(t, testRefusedDependencies(deps))
	})

	t.Run("ShouldImportNoPublicPackageForTheAddressGuard", func(t *testing.T) {
		deps := testDependencies(t, os.DirFS(".."), "addressguard")

		require.Contains(t, deps, testModule+"/addressguard")

		for _, dep := range deps {
			if dep != testModule+"/addressguard" && dep != testModule+"/clock" {
				assert.True(t, strings.HasPrefix(dep, testModule+"/internal/"), dep)
			}
		}
	})

	t.Run("ShouldNotBeImportedByAPackageOfTheModule", func(t *testing.T) {
		importers, files := testImporters(t, os.DirFS(".."))

		assert.Greater(t, files, 100)
		assert.Empty(t, importers)
	})
}

func TestImportBoundaryHelpers(t *testing.T) {
	t.Run("ShouldRefuseEveryOtherPackageOfTheModule", func(t *testing.T) {
		refused := []string{
			testModule,
			testModule + "/clock/other",
			testModule + "/compose",
			testModule + "/federation/entity",
			testModule + "/federation/federationtest",
			testModule + "/handler/oidfed",
			testModule + "/internals",
			testModule + "/storage",
			testModule + "/token/hmac",
			testModule + "/token/jwt/other",
		}

		accepted := []string{
			"authelia.com/provider/jose",
			"authelia.com/provider/oauth2client",
			"context",
			testModule + "/addressguard",
			testModule + "/clock",
			testModule + "/federation",
			testModule + "/internal/clone",
			testModule + "/token/jwt",
			testModule + "/x/errorsx",
			testPackage,
			testPackage + "/sub",
		}

		assert.Equal(t, refused, testRefusedDependencies(append(slices.Clone(accepted), refused...)))
	})

	t.Run("ShouldReachEveryDependency", func(t *testing.T) {
		source := func(constraint string, imports ...string) *fstest.MapFile {
			return &fstest.MapFile{Data: []byte(constraint + "package a\n\nimport (\n\t_ \"context\"\n\t_ \"" + strings.Join(imports, "\"\n\t_ \"") + "\"\n)\n")}
		}

		deps := testDependencies(t, fstest.MapFS{
			"federationclient/provider.go":      source("", testModule+"/federation"),
			"federationclient/provider_test.go": source("", testModule+"/storage"),
			"federationclient/zz_windows.go":    source("", testModule+"/internal/a"),
			"federationclient/_ignored.go":      source("", testModule+"/storage"),
			"federationclient/.ignored.go":      source("", testModule+"/storage"),
			"federationclient/sub/deep/a.go":    source("", testModule+"/compose"),
			"federationclient/testdata/a.go":    source("", testModule+"/storage"),
			"federation/a.go":                   source("", testModule+"/internal/b", "authelia.com/provider/jose"),
			"internal/a/a.go":                   source("//go:build ignore && !cgo\n\n", testModule),
			"internal/b/b.go":                   source("", testModule+"/federation"),
			"root.go":                           source("", testModule+"/handler/a"),
			"handler/a/a.go":                    source("", "fmt"),
			"compose/a.go":                      source("", "fmt"),
		}, "federationclient")

		assert.Equal(t, []string{testModule, testModule + "/compose", testModule + "/federation", testPackage, testPackage + "/sub/deep", testModule + "/handler/a", testModule + "/internal/a", testModule + "/internal/b"}, deps)
		assert.Equal(t, []string{testModule, testModule + "/compose", testModule + "/handler/a"}, testRefusedDependencies(deps))
	})

	t.Run("ShouldFindEveryImporter", func(t *testing.T) {
		importer := &fstest.MapFile{Data: []byte("package a\n\nimport _ \"" + testPackage + "\"\n")}

		importers, files := testImporters(t, fstest.MapFS{
			"root.go":                      importer,
			"root_test.go":                 importer,
			"handler/a/a.go":               importer,
			"handler/a/windows.go":         {Data: append([]byte("//go:build windows\n\n"), importer.Data...)},
			"handler/a/_ignored.go":        importer,
			"handler/a/.ignored.go":        importer,
			"handler/b/b.go":               {Data: []byte("package b\n\nimport _ \"" + testPackage + "/sub\"\n")},
			"handler/c/c.go":               {Data: []byte("package c\n\nimport _ \"" + testPackage + "s\"\n")},
			"handler/d/d.go":               {Data: []byte("package d\n\nimport _ \"" + testModule + "/\\x66ederationclient\"\n")},
			"handler/e/e.go":               {Data: []byte("package e\n\nimport _ `" + testPackage + "`\n")},
			"federationclient/provider.go": importer,
			".hidden/a.go":                 importer,
			"a/testdata/a.go":              importer,
		})

		assert.Equal(t, 7, files)
		assert.Equal(t, []string{"handler/a/a.go", "handler/a/windows.go", "handler/b/b.go", "handler/d/d.go", "handler/e/e.go", "root.go"}, importers)
	})
}

func testRefusedDependencies(deps []string) (refused []string) {
	for _, dep := range deps {
		name, ok := strings.CutPrefix(dep, testModule)

		switch {
		case !ok, name != "" && name[0] != '/':
		case name == "/addressguard", name == "/clock", name == "/federation", name == "/federationclient", name == "/token/jwt":
		case strings.HasPrefix(name, "/federationclient/"):
		case strings.HasPrefix(name, "/internal/"), strings.HasPrefix(name, "/x/"):
		default:
			refused = append(refused, dep)
		}
	}

	return refused
}

// The files are read and not listed by the go command, so that those of every build constraint are found and the cached
// result of the test is not used after one of them has changed.
func testDependencies(t *testing.T, root fs.FS, dirs ...string) (deps []string) {
	t.Helper()

	for _, dir := range dirs {
		require.NoError(t, fs.WalkDir(root, dir, func(name string, entry fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case testIsSkipped(entry):
				return fs.SkipDir
			case !entry.IsDir() && testIsSource(name) && !slices.Contains(deps, testModule+"/"+path.Dir(name)):
				deps = append(deps, testModule+"/"+path.Dir(name))
			}

			return nil
		}))
	}

	for i := 0; i < len(deps); i++ {
		dir := cmp.Or(strings.TrimPrefix(strings.TrimPrefix(deps[i], testModule), "/"), ".")

		entries, err := fs.ReadDir(root, dir)
		require.NoError(t, err)

		for _, entry := range entries {
			if entry.IsDir() || !testIsSource(entry.Name()) {
				continue
			}

			for _, imported := range testImports(t, root, path.Join(dir, entry.Name())) {
				if (imported == testModule || strings.HasPrefix(imported, testModule+"/")) && !slices.Contains(deps, imported) {
					deps = append(deps, imported)
				}
			}
		}
	}

	slices.Sort(deps)

	return deps
}

func testImporters(t *testing.T, root fs.FS) (importers []string, files int) {
	t.Helper()

	require.NoError(t, fs.WalkDir(root, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if testIsSkipped(entry) || (entry.IsDir() && name == "federationclient") {
			return fs.SkipDir
		}

		if entry.IsDir() || !testIsSource(name) {
			return nil
		}

		files++

		if slices.ContainsFunc(testImports(t, root, name), func(imported string) bool {
			return imported == testPackage || strings.HasPrefix(imported, testPackage+"/")
		}) {
			importers = append(importers, name)
		}

		return nil
	}))

	return importers, files
}

func testIsSkipped(entry fs.DirEntry) (is bool) {
	name := entry.Name()

	return entry.IsDir() && name != "." && (name[0] == '.' || name[0] == '_' || name == "testdata")
}

func testIsSource(name string) (is bool) {
	name = path.Base(name)

	return name[0] != '_' && name[0] != '.' && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

func testImports(t *testing.T, root fs.FS, name string) (imports []string) {
	t.Helper()

	source, err := fs.ReadFile(root, name)
	require.NoError(t, err)

	parsed, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ImportsOnly)
	require.NoError(t, err)

	for _, spec := range parsed.Imports {
		value, err := strconv.Unquote(spec.Path.Value)
		require.NoError(t, err)

		imports = append(imports, value)
	}

	return imports
}
