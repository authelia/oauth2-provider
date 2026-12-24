// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"encoding/base64"
	"io"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecode_Examples(t *testing.T) {
	testCases := []struct {
		name     string
		bits     int
		lst      string
		bytes    []byte
		statuses []uint8
	}{
		{"ShouldDecodeOneBit", 1, "eNrbuRgAAhcBXQ", []byte{0xB9, 0xA3}, []uint8{1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1}},
		{"ShouldDecodeTwoBits", 2, "eNo76fITAAPfAgc", []byte{0xC9, 0x44, 0xF9}, []uint8{1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			list, err := Decode(tc.bits, tc.lst, 0)
			require.NoError(t, err)

			assert.Equal(t, tc.bytes, list.Bytes())
			assert.Equal(t, tc.bits, list.Bits())
			assert.Equal(t, uint64(len(tc.statuses)), list.Len())

			for index, expected := range tc.statuses {
				status, err := list.Get(uint64(index))
				require.NoError(t, err)
				assert.Equal(t, expected, status, "index %d", index)
			}
		})
	}
}

func TestList_Vectors(t *testing.T) {
	for name, vector := range loadTestVectors(t) {
		t.Run(name, func(t *testing.T) {
			expected := make(map[uint64]uint8, len(vector.Statuses))

			for _, entry := range vector.Statuses {
				expected[entry[0]] = uint8(entry[1])
			}

			built := newTestList(t, vector.Bits, vector.Size, expected)

			lst, err := built.Encode()
			require.NoError(t, err)

			roundTrip, err := Decode(vector.Bits, lst, 0)
			require.NoError(t, err)

			decoded, err := Decode(vector.Bits, vector.LST, 0)
			require.NoError(t, err)

			assert.Equal(t, vector.Size, decoded.Len())
			assert.Equal(t, built.Bytes(), decoded.Bytes())

			for _, list := range []*List{roundTrip, decoded} {
				for index, status := range expected {
					actual, err := list.Get(index)
					require.NoError(t, err)
					assert.Equal(t, status, actual, "index %d", index)
				}

				for index, b := range list.Bytes() {
					if b == 0 {
						continue
					}

					perByte := uint64(8 / vector.Bits)

					for i := uint64(index) * perByte; i < uint64(index+1)*perByte; i++ {
						status, err := list.Get(i)
						require.NoError(t, err)
						assert.Equal(t, expected[i], status, "index %d", i)
					}
				}
			}
		})
	}
}

func TestList_Encode(t *testing.T) {
	list := newTestList(t, 2, 12, map[uint64]uint8{0: 1, 1: 2, 3: 3, 5: 1, 7: 1, 8: 1, 9: 2, 10: 3, 11: 3})

	lst, err := list.Encode()
	require.NoError(t, err)

	assert.NotContains(t, lst, "=")
	assert.NotContains(t, lst, "+")
	assert.NotContains(t, lst, "/")

	raw, err := base64.RawURLEncoding.DecodeString(lst)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw), 2)
	assert.Equal(t, []byte{0x78, 0xDA}, raw[:2])

	decoded, err := Decode(2, lst, 0)
	require.NoError(t, err)
	assert.Equal(t, []byte{0xC9, 0x44, 0xF9}, decoded.Bytes())
}

func TestList_Bounds(t *testing.T) {
	testCases := []struct {
		name string
		bits int
	}{
		{"ShouldRejectZeroBits", 0},
		{"ShouldRejectThreeBits", 3},
		{"ShouldRejectSixteenBits", 16},
		{"ShouldRejectNegativeBits", -1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewList(tc.bits, 8)
			assert.ErrorIs(t, err, ErrInvalidBits)

			_, err = Decode(tc.bits, "eNrbuRgAAhcBXQ", 0)
			assert.ErrorIs(t, err, ErrInvalidBits)

			_, err = NewListFromBytes(tc.bits, []byte{0x01})
			assert.ErrorIs(t, err, ErrInvalidBits)
		})
	}

	_, err := NewList(1, 0)
	assert.ErrorIs(t, err, ErrInvalidList)

	_, err = NewListFromBytes(1, nil)
	assert.ErrorIs(t, err, ErrInvalidList)

	list, err := NewList(1, 12)
	require.NoError(t, err)
	assert.Len(t, list.Bytes(), 2)
	assert.Equal(t, uint64(16), list.Len())

	_, err = list.Get(list.Len())
	assert.ErrorIs(t, err, ErrIndexOutOfBounds)

	assert.ErrorIs(t, list.Set(list.Len(), 1), ErrIndexOutOfBounds)
	assert.ErrorIs(t, list.Set(0, 2), ErrInvalidStatus)

	two, err := NewList(2, 4)
	require.NoError(t, err)
	assert.ErrorIs(t, two.Set(0, 4), ErrInvalidStatus)
	assert.NoError(t, two.Set(3, 3))

	eight, err := NewList(8, 3)
	require.NoError(t, err)
	assert.NoError(t, eight.Set(2, 0xFF))

	status, err := eight.Get(2)
	require.NoError(t, err)
	assert.Equal(t, uint8(0xFF), status)

	bytesCopy := eight.Bytes()
	bytesCopy[2] = 0
	status, err = eight.Get(2)
	require.NoError(t, err)
	assert.Equal(t, uint8(0xFF), status)

	source := []byte{0xB9, 0xA3}
	fromBytes, err := NewListFromBytes(1, source)
	require.NoError(t, err)

	source[0] = 0
	status, err = fromBytes.Get(0)
	require.NoError(t, err)
	assert.Equal(t, uint8(1), status)
	assert.Equal(t, uint64(16), fromBytes.Len())
}

func TestDecode_Rejects(t *testing.T) {
	valid := testDeflate(t, []byte{0xB9, 0xA3})

	testCases := []struct {
		name     string
		lst      string
		max      int
		expected error
	}{
		{"ShouldRejectPadding", base64.URLEncoding.EncodeToString([]byte{0x78, 0xDA, 0x01}) + "=", 0, ErrInvalidList},
		{"ShouldRejectPaddedEncoding", base64.URLEncoding.EncodeToString(valid), 0, ErrInvalidList},
		{"ShouldRejectStandardCharacters", "eNrbuRgAAhcBXQ+/", 0, ErrInvalidList},
		{"ShouldRejectLineBreaks", "eNrbuRgA\nAhcBXQ", 0, ErrInvalidList},
		{"ShouldRejectNotZlib", base64.RawURLEncoding.EncodeToString([]byte("not a zlib stream")), 0, ErrInvalidList},
		{"ShouldRejectEmptyString", "", 0, ErrInvalidList},
		{"ShouldRejectEmptyStream", base64.RawURLEncoding.EncodeToString(testDeflate(t, nil)), 0, ErrInvalidList},
		{"ShouldRejectTruncatedStream", base64.RawURLEncoding.EncodeToString(valid[:len(valid)-2]), 0, ErrInvalidList},
		{"ShouldRejectTrailingData", base64.RawURLEncoding.EncodeToString(append(append([]byte{}, valid...), 0x00)), 0, ErrInvalidList},
		{"ShouldRejectRawDeflate", base64.RawURLEncoding.EncodeToString(valid[2 : len(valid)-4]), 0, ErrInvalidList},
		{"ShouldRejectOverDefaultLimit", base64.RawURLEncoding.EncodeToString(testDeflate(t, make([]byte, DefaultMaxListBytes+1))), 0, ErrListTooLarge},
		{"ShouldRejectOverLimit", base64.RawURLEncoding.EncodeToString(testDeflate(t, make([]byte, 17))), 16, ErrListTooLarge},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			list, err := Decode(1, tc.lst, tc.max)
			assert.Nil(t, list)
			assert.ErrorIs(t, err, tc.expected)
		})
	}

	list, err := Decode(1, base64.RawURLEncoding.EncodeToString(testDeflate(t, make([]byte, DefaultMaxListBytes))), 0)
	require.NoError(t, err)
	assert.Equal(t, uint64(DefaultMaxListBytes*8), list.Len())
}

func TestReadLimited(t *testing.T) {
	unbounded, err := readLimited(strings.NewReader("abc"), math.MaxInt)
	require.NoError(t, err)
	assert.Equal(t, []byte("abc"), unbounded)

	list, err := Decode(1, "eNrbuRgAAhcBXQ", math.MaxInt)
	require.NoError(t, err)
	assert.Equal(t, []byte{0xB9, 0xA3}, list.Bytes())

	reader := &testCountingReader{}

	data, err := readLimited(reader, 1024)
	assert.Nil(t, data)
	assert.ErrorIs(t, err, ErrListTooLarge)
	assert.LessOrEqual(t, reader.n, 1025)

	data, err = readLimited(strings.NewReader("abc"), 3)
	require.NoError(t, err)
	assert.Equal(t, []byte("abc"), data)
	assert.LessOrEqual(t, cap(data), 4)

	data, err = readLimited(io.MultiReader(strings.NewReader("ab"), &testErrorReader{}), 16)
	assert.Nil(t, data)
	assert.ErrorIs(t, err, errTestRead)
}
