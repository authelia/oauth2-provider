// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"authelia.com/provider/oauth2/internal/clone"
)

// Headers is the jwt headers.
type Headers struct {
	Extra map[string]any `json:"extra"`
}

// NewHeaders returns new Headers with an empty Extra map.
func NewHeaders() *Headers {
	return &Headers{Extra: map[string]any{}}
}

// Clone returns a deep copy of the headers, or nil if h is nil.
func (h *Headers) Clone() *Headers {
	if h == nil {
		return nil
	}

	return &Headers{Extra: clone.Map(h.Extra)}
}

// ToMap will transform the headers to a map structure.
func (h *Headers) ToMap() map[string]any {
	var (
		// ASVS v5.0.0-9.1.2: Only the selected algorithm creates a token. An 'alg' in the extra headers cannot replace
		// it.
		filter = map[string]bool{JSONWebTokenHeaderAlgorithm: true}
		extra  = map[string]any{}
	)

	// filter known values from extra.
	for k, v := range h.Extra {
		if _, ok := filter[k]; !ok {
			extra[k] = v
		}
	}

	return extra
}

// Add will add a key-value pair to the extra field.
func (h *Headers) Add(key string, value any) {
	if h.Extra == nil {
		h.Extra = make(map[string]any)
	}

	h.Extra[key] = value
}

// Get will get a value from the extra field based on a given key.
func (h *Headers) Get(key string) any {
	return h.Extra[key]
}

// SetDefaultString sets the extra field with the given key to value, unless it already holds a non-empty string.
func (h *Headers) SetDefaultString(key, value string) {
	if h.Extra == nil {
		h.Extra = make(map[string]any)
	}

	var (
		v  any
		s  string
		ok bool
	)

	if v, ok = h.Extra[key]; !ok {
		h.Extra[key] = value

		return
	}

	if s, ok = v.(string); ok && len(s) != 0 {
		return
	}

	h.Extra[key] = value
}

// ToMapClaims will return a jwt-go MapClaims representation.
func (h Headers) ToMapClaims() MapClaims {
	return h.ToMap()
}
