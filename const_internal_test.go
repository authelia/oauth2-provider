// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"sync"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/internal/httpguard"
)

const pipelineTestGrantType = "urn:test:params:grant-type:stored"

const (
	testRARActionRead  = "read"
	testRARActionWrite = "write"
)

const testIssuer = "https://as.example.com"

const testFAPI1RedirectURI = "https://client.example.com/cb"

const testFAPI2RedirectURI = "https://client.example.com/cb"

const testHAIPThumbprint = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"

const (
	expectedEnglish = "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. HTTP method is 'GET', expected 'POST'."
	expectedSpanish = "A la solicitud le falta un parámetro obligatorio, incluye un valor de parámetro no válido, incluye un parámetro más de una vez o tiene un formato incorrecto. El método HTTP es 'GET', esperado 'POST'."
)

var errRoundTrip = errors.New("roundtrip error")

const addressDialDelay = httpguard.AddressDialDelay

const testFederationIssuer = "https://op.example.net"

const (
	federationFetchIssuer = "https://op.example"
	federationFetchPath   = "https://client.example.com/app"
	federationFetchHost   = "https://client.example.com"

	fetchNone       = ""
	fetchOrdinary   = "ordinary"
	fetchDocument   = "document"
	fetchFederation = "federation"
	fetchNotifier   = "notifier"
)

var federationFetchEncryptionKey = sync.OnceValue(gen.MustRSAKey)
