// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"errors"
)

var (
	// ErrInvalidBits is returned when bits is not 1, 2, 4 or 8. Section 4.1.
	ErrInvalidBits = errors.New("status list bits must be 1, 2, 4 or 8")

	// ErrInvalidList is returned when lst is not the base64url-encoded ZLIB compressed byte array. Section 4.2.
	ErrInvalidList = errors.New("status list is invalid")

	// ErrListTooLarge is returned when an inflated Status List exceeds the size limit. Section 11.1.
	ErrListTooLarge = errors.New("status list exceeds the size limit")

	// ErrIndexOutOfBounds is returned when an index is outside the Status List. Section 8.3.
	ErrIndexOutOfBounds = errors.New("status list index is out of bounds")

	// ErrInvalidStatus is returned when a status value does not fit the bits of the Status List. Section 7.
	ErrInvalidStatus = errors.New("status value does not fit the status list bits")

	// ErrInvalidReference is returned when the status_list reference is invalid. Section 6.2.
	ErrInvalidReference = errors.New("status list reference is invalid")

	// ErrTokenInvalid is returned when a Status List Token is invalid. Section 5.1 and Section 8.3.
	ErrTokenInvalid = errors.New("status list token is invalid")

	// ErrSubjectMismatch is returned when the sub claim differs from the uri of the reference. Section 8.3.
	ErrSubjectMismatch = errors.New("status list token subject does not match the reference uri")

	// ErrExpired is returned when the Status List Token is expired. Section 8.3.
	ErrExpired = errors.New("status list token is expired")

	// ErrStale is returned when the Status List Token is older than the local freshness policy. Section 8.3.
	ErrStale = errors.New("status list token is older than the permitted age")

	// ErrFetch is returned when the Status List Token cannot be retrieved. Section 8.1 and Section 8.2.
	ErrFetch = errors.New("status list token could not be fetched")

	// ErrUnchecked is returned by Check when a Referenced Token names a Status List and no checker is configured.
	// Section 8.3.
	ErrUnchecked = errors.New("status list reference is not checked")

	// ErrUnresolved is returned by Check when the status of a Referenced Token cannot be determined. Section 8.3.
	ErrUnresolved = errors.New("status could not be determined")

	// ErrNotAccepted is returned by Check when the status of a Referenced Token is not an accepted value. Section 7.
	ErrNotAccepted = errors.New("status is not accepted")

	// ErrSigningKey is returned when the Status List Token signing key or chain fails the issuer checks. HAIP 1.0
	// Section 6.1.
	ErrSigningKey = errors.New("status list token signing key is invalid")
)
