// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Metadata is the value of the 'metadata' Claim of an Entity Statement: the metadata parameters of each Entity Type
// by its Entity Type Identifier. The metadata of an Entity Type is a JSON object, which is permitted to be empty, and
// no metadata parameter is null. A number is a [json.Number].
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5
type Metadata map[string]map[string]any

func decodeMetadata(raw json.RawMessage) (metadata Metadata, err error) {
	var types map[string]json.RawMessage

	if types, err = decodeObject(raw); err != nil {
		return nil, fmt.Errorf("federation: the metadata is not a JSON object: %w", err)
	}

	metadata = make(Metadata, len(types))

	for entityType, value := range types {
		var parameters map[string]any

		if _, err = decodeObject(value); err != nil {
			return nil, fmt.Errorf("federation: the metadata of an Entity Type is not a JSON object: %w", err)
		}

		if err = decodeStrict(value, &parameters); err != nil {
			return nil, fmt.Errorf("federation: the metadata of an Entity Type is not a JSON object: %w", err)
		}

		for _, parameter := range parameters {
			if parameter == nil {
				return nil, errors.New("federation: the metadata of an Entity Type has a metadata parameter which is null")
			}
		}

		metadata[entityType] = parameters
	}

	return metadata, nil
}

func applySuperiorMetadata(subject, superior Metadata) (metadata Metadata, err error) {
	if metadata, err = copyMetadata(subject); err != nil {
		return nil, err
	}

	for _, entityType := range slices.Sorted(maps.Keys(superior)) {
		parameters, ok := metadata[entityType]
		if !ok {
			continue
		}

		var provided map[string]any

		if provided, err = copyParameters(entityType, superior[entityType]); err != nil {
			return nil, err
		}

		maps.Copy(parameters, provided)
	}

	return metadata, nil
}

func copyMetadata(metadata Metadata) (copied Metadata, err error) {
	copied = make(Metadata, len(metadata))

	for _, entityType := range slices.Sorted(maps.Keys(metadata)) {
		if copied[entityType], err = copyParameters(entityType, metadata[entityType]); err != nil {
			return nil, err
		}
	}

	return copied, nil
}

func copyParameters(entityType string, parameters map[string]any) (copied map[string]any, err error) {
	copied = make(map[string]any, len(parameters))

	for _, parameter := range slices.Sorted(maps.Keys(parameters)) {
		if parameters[parameter] == nil {
			return nil, &parameterError{entityType, parameter, errNullParameter}
		}

		if copied[parameter], err = copyValue(parameters[parameter]); err != nil {
			return nil, &parameterError{entityType, parameter, err}
		}
	}

	return copied, nil
}

type parameterError struct {
	entityType string
	parameter  string
	cause      error
}

func (e *parameterError) Error() (message string) {
	return fmt.Sprintf("federation: the metadata parameter %s of the Entity Type %s is null or is not a JSON value: %v", quoteName(e.parameter), quoteName(e.entityType), e.cause)
}

func (e *parameterError) Unwrap() (cause error) {
	return e.cause
}

var errNullParameter = errors.New("a metadata parameter is null")
