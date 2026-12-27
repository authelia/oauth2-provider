// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"fmt"
)

// Select applies the pointer to the root of a JSON-based credential decoded into map[string]any and []any values and
// returns the selected elements. An element without the key or index is skipped, so a wildcard can select a subset of
// the array, and an empty selection is ErrNoSelection. OpenID4VP 1.0 Section 7.1.1, OpenID4VCI 1.0 Appendix C.1.1.
func (p Pointer) Select(root any) ([]any, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}

	selected := []any{root}

	for i, component := range p {
		next := make([]any, 0, len(selected))

		for _, element := range selected {
			switch component.kind {
			case kindKey:
				// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. A name only selects from an object.
				object, ok := element.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%w: component %d", ErrNotObject, i)
				}

				if value, ok := object[component.key]; ok {
					next = append(next, value)
				}
			case kindWildcard:
				// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. A wildcard only selects from an array.
				array, ok := element.([]any)
				if !ok {
					return nil, fmt.Errorf("%w: component %d", ErrNotArray, i)
				}

				next = append(next, array...)
			default:
				// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. An index only selects from an array.
				array, ok := element.([]any)
				if !ok {
					return nil, fmt.Errorf("%w: component %d", ErrNotArray, i)
				}

				// ASVS v5.0.0-1.4.2: Ranges are checked. An index past the end of the array selects nothing.
				if component.index < len(array) {
					next = append(next, array[component.index])
				}
			}
		}

		selected = next
	}

	if len(selected) == 0 {
		return nil, ErrNoSelection
	}

	return selected, nil
}
