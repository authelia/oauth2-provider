// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"encoding/json"
	"testing"
)

func FuzzUnmarshal(f *testing.F) {
	for _, seed := range []string{`["name"]`, `["degrees",null,"type"]`, `["nationalities",1]`, `[]`, `["a",-1]`, `["a",1.5]`, `null`, `[null,0,"x"]`} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var pointer Pointer

		if err := json.Unmarshal(data, &pointer); err != nil {
			return
		}

		encoded, err := json.Marshal(pointer)
		if err != nil {
			t.Fatalf("accepted pointer did not marshal: %v", err)
		}

		var again Pointer

		if err = json.Unmarshal(encoded, &again); err != nil {
			t.Fatalf("re-marshaled pointer %s was rejected: %v", encoded, err)
		}

		if again.String() != pointer.String() {
			t.Fatalf("round trip changed %s to %s", pointer.String(), again.String())
		}

		_, _ = pointer.Select(map[string]any{"a": []any{map[string]any{"b": 1}}})
	})
}
