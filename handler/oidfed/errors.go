// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"errors"
	"net/http"

	"authelia.com/provider/oauth2/federation"
)

// errSignedJWKS keeps what a server answered from the party which chose the URL.
var errSignedJWKS = errors.New("the signed JWK Set was not served")

var (
	errInvalidClientMetadata = &federation.Error{
		Code:        "invalid_client_metadata",
		Description: "The metadata of the client is not accepted by this authorization server.",
		Status:      http.StatusBadRequest,
	}

	errInvalidRedirectURI = &federation.Error{
		Code:        "invalid_redirect_uri",
		Description: "A redirect URI of the client is not accepted by this authorization server.",
		Status:      http.StatusBadRequest,
	}
)

var (
	errDomainLimit      = errors.New("oidfed: the limit of registrations of the domain is reached")
	errChanged          = errors.New("oidfed: the registration was made by another request")
	errRegistrationType = errors.New("oidfed: the entity does not support the registration type")
)
