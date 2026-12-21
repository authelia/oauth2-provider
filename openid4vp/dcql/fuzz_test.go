// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func FuzzParse(f *testing.F) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.json"))
	if err != nil {
		f.Fatal(err)
	}

	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}

		f.Add(data)
	}

	f.Add([]byte(`{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"trusted_authorities":[{"type":"aki","values":["s9tIpPmhxdiuNkHMEWNpYim8S8Y"]}],"claims":[{"id":"a","path":["n",null,0],"values":[1,"x",true]}],"claim_sets":[["a"]]}]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		query, err := Parse(data)
		if err != nil {
			return
		}

		encoded, err := json.Marshal(query)
		if err != nil {
			t.Fatalf("parsed query did not marshal: %v", err)
		}

		if _, err = Parse(encoded); err != nil {
			t.Fatalf("re-marshaled query %s was rejected: %v", encoded, err)
		}

		for i := range query.Credentials {
			for _, bound := range []bool{true, false} {
				_, _ = query.Credentials[i].Match(context.Background(), &Credential{Format: FormatSDJWTVC, Types: []string{"urn:pid"}, Claims: map[string]any{"n": []any{[]any{json.Number("1")}}}, HolderBound: bound}, nil)
			}
		}

		_ = query.Satisfied(map[string]int{"pid": 1})
	})
}
