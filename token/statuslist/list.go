// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// List is an uncompressed Status List. Section 4.1.
type List struct {
	bits    int
	width   uint64
	entries []byte
}

// NewList returns a List of at least size entries of bits each, all StatusValid. Section 4.1.
func NewList(bits int, size uint64) (list *List, err error) {
	width, ok := bitWidth(bits)
	if !ok {
		return nil, ErrInvalidBits
	}

	if size == 0 {
		return nil, fmt.Errorf("%w: no entries", ErrInvalidList)
	}

	// ASVS v5.0.0-1.4.2: Integer overflow is prevented. A size whose number of bits does not fit an int is refused.
	if size > (math.MaxInt-7)/width {
		return nil, ErrListTooLarge
	}

	return &List{bits: bits, width: width, entries: make([]byte, (size*width+7)/8)}, nil
}

// NewListFromBytes returns a List over a copy of the uncompressed byte array. Section 4.1.
func NewListFromBytes(bits int, entries []byte) (list *List, err error) {
	width, ok := bitWidth(bits)
	if !ok {
		return nil, ErrInvalidBits
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no entries", ErrInvalidList)
	}

	return &List{bits: bits, width: width, entries: bytes.Clone(entries)}, nil
}

// Decode decodes lst, the base64url-encoded ZLIB compressed byte array, inflating at most maxBytes bytes. A maxBytes
// of zero or less uses DefaultMaxListBytes. Section 4.1, Section 4.2 and Section 11.1.
func Decode(bits int, lst string, maxBytes int) (list *List, err error) {
	width, ok := bitWidth(bits)
	if !ok {
		return nil, ErrInvalidBits
	}

	if maxBytes <= 0 {
		maxBytes = DefaultMaxListBytes
	}

	// The decoder skips line breaks, which base64url does not permit. RFC 4648 Section 3.3.
	// ASVS v5.0.0-1.5.3: Input is parsed consistently. Line breaks, which the decoder would skip, are refused.
	if lst == "" || strings.ContainsAny(lst, "\r\n") {
		return nil, ErrInvalidList
	}

	compressed, err := base64.RawURLEncoding.Strict().DecodeString(lst)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	source := bytes.NewReader(compressed)

	reader, err := zlib.NewReader(source)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	// ASVS v5.0.0-15.2.2: Decompression cannot exhaust memory. A list larger than the limit is refused while it is
	// inflated.
	entries, err := readLimited(reader, maxBytes)
	if err != nil {
		if errors.Is(err, ErrListTooLarge) {
			return nil, err
		}

		return nil, fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	if err = reader.Close(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	// ASVS v5.0.0-1.5.3: Input is parsed consistently. Data after the compressed stream is refused and not ignored.
	if source.Len() != 0 {
		return nil, fmt.Errorf("%w: data after the compressed stream", ErrInvalidList)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no entries", ErrInvalidList)
	}

	return &List{bits: bits, width: width, entries: entries}, nil
}

// Bits returns the number of bits of each status.
func (l *List) Bits() int {
	return l.bits
}

// Len returns the number of entries.
func (l *List) Len() uint64 {
	if l.width == 0 {
		return 0
	}

	return uint64(len(l.entries)) * 8 / l.width
}

// Bytes returns a copy of the uncompressed byte array.
func (l *List) Bytes() []byte {
	return bytes.Clone(l.entries)
}

// Get returns the status at index. Section 4.1 and Section 8.3.
func (l *List) Get(index uint64) (status uint8, err error) {
	// ASVS v5.0.0-1.4.2: Ranges are checked. An index outside of the list is an error.
	if index >= l.Len() {
		return 0, ErrIndexOutOfBounds
	}

	offset, shift := l.position(index)

	return (l.entries[offset] >> shift) & l.mask(), nil
}

// Set sets the status at index. Section 4.1 and Section 7.
func (l *List) Set(index uint64, status uint8) (err error) {
	// ASVS v5.0.0-1.4.2: Ranges are checked. An index outside of the list is an error.
	if index >= l.Len() {
		return ErrIndexOutOfBounds
	}

	// ASVS v5.0.0-1.4.2: Ranges are checked. A status which does not fit its bits would change its neighbors and is
	// refused.
	if status&^l.mask() != 0 {
		return ErrInvalidStatus
	}

	offset, shift := l.position(index)

	l.entries[offset] = l.entries[offset]&^(l.mask()<<shift) | status<<shift

	return nil
}

// Encode returns the base64url-encoded ZLIB compressed byte array at the highest compression level. Section 4.1
// and Section 4.2.
func (l *List) Encode() (lst string, err error) {
	if l.width == 0 || len(l.entries) == 0 {
		return "", ErrInvalidList
	}

	buf := &bytes.Buffer{}

	writer, err := zlib.NewWriterLevel(buf, zlib.BestCompression)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	if _, err = writer.Write(l.entries); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	if err = writer.Close(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidList, err)
	}

	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

// position returns the byte offset and the shift of the status at index, packed from the least significant bit.
// Section 4.1.
func (l *List) position(index uint64) (offset uint64, shift uint) {
	bit := index * l.width

	return bit / 8, uint(bit % 8)
}

func (l *List) mask() uint8 {
	return uint8(1<<l.bits - 1)
}

// bitWidth returns bits as a width when it is 1, 2, 4 or 8. Section 4.1.
func bitWidth(bits int) (width uint64, ok bool) {
	switch bits {
	case 1:
		return 1, true
	case 2:
		return 2, true
	case 4:
		return 4, true
	case 8:
		return 8, true
	default:
		return 0, false
	}
}

// readLimited reads r to the end, returning ErrListTooLarge once more than limit bytes are read. The buffer never
// grows beyond limit plus one byte.
func readLimited(r io.Reader, limit int) (data []byte, err error) {
	limit = min(limit, math.MaxInt-1)
	data = make([]byte, 0, min(readChunk, limit+1))

	for {
		if len(data) == cap(data) {
			// ASVS v5.0.0-15.2.2: Resource use is bounded. The buffer never grows beyond the limit plus one byte.
			grown := make([]byte, len(data), min(2*cap(data), limit+1))
			copy(grown, data)
			data = grown
		}

		n, err := r.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]

		switch {
		case len(data) > limit:
			return nil, ErrListTooLarge
		case errors.Is(err, io.EOF):
			return data, nil
		case err != nil:
			return nil, err
		}
	}
}
