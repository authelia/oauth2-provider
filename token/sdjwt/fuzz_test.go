// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"strings"
	"testing"
	"time"
)

func FuzzParse(f *testing.F) {
	for _, seed := range []string{testRFCSDJWT, testRFCPresentation, "", "~", "a.b.c~", "a.b.c~d~e.f.g"} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data string) {
		parsed, err := Parse(data)
		if err != nil {
			return
		}

		if parsed.String() != data {
			t.Fatalf("round trip changed %q to %q", data, parsed.String())
		}
	})
}

func FuzzVerify(f *testing.F) {
	for _, seed := range []string{testRFCSDJWT, testRFCPresentation, "a.b.c~", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln~"} {
		f.Add(seed)
	}

	key := rfcIssuerKey()

	f.Fuzz(func(t *testing.T, data string) {
		_, _ = Verify(t.Context(), data, &VerifyOptions{IssuerKey: key, Clock: testClock{now: time.Unix(testRFCIssuedAt+60, 0)}})
		_, _ = Verify(t.Context(), data, &VerifyOptions{IssuerKey: key, KeyBinding: &KeyBindingPolicy{Audience: testRFCKeyBindingAudience, Nonce: testRFCKeyBindingNonce}, Clock: testClock{now: time.Unix(testRFCKeyBindingIssuedAt, 0)}})
	})
}

func FuzzProcess(f *testing.F) {
	f.Add(`{"_sd":["X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"],"a":[{"...":"x"}]}`, testRFCDisclosureFamilyNameCompact)
	f.Add(`{"a":{"a":{"a":[[[[{"_sd":[]}]]]]}}}`, "")

	f.Fuzz(func(t *testing.T, payload, disclosures string) {
		value, err := unmarshalJSON([]byte(payload))
		if err != nil {
			return
		}

		object, ok := value.(map[string]any)
		if !ok {
			return
		}

		var decoded []*Disclosure

		for _, encoded := range strings.Split(disclosures, "~") {
			if disclosure, err := DecodeDisclosure(encoded); err == nil {
				decoded = append(decoded, disclosure)
			}
		}

		processed, err := process(object, decoded, HashSHA256)
		if err == nil && processed == nil {
			t.Fatal("no payload and no error")
		}
	})
}
