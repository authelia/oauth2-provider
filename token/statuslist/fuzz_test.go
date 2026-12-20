// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"testing"
)

func FuzzDecode(f *testing.F) {
	for _, vector := range loadTestVectors(f) {
		f.Add(vector.Bits, vector.LST)
	}

	f.Add(1, "eNrbuRgAAhcBXQ")
	f.Add(2, "eNo76fITAAPfAgc")

	f.Fuzz(func(t *testing.T, bits int, lst string) {
		list, err := Decode(bits, lst, 0)
		if err != nil {
			if list != nil {
				t.Fatalf("list returned with error %v", err)
			}

			return
		}

		if n := len(list.Bytes()); n == 0 || n > DefaultMaxListBytes {
			t.Fatalf("list of %d bytes", n)
		}

		if list.Len() != uint64(len(list.Bytes()))*8/uint64(list.Bits()) {
			t.Fatalf("list length %d does not match %d bytes of %d bits", list.Len(), len(list.Bytes()), list.Bits())
		}
	})
}
