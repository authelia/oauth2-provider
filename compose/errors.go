// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"errors"
)

// ErrJWTSecuredAuthorizeResponseModeIssuer is returned by ValidateJWTSecuredAuthorizeResponseMode when the JWT Secured
// Authorization Response Mode is enabled without an issuer.
var ErrJWTSecuredAuthorizeResponseModeIssuer = errors.New("oauth2: the JWT Secured Authorization Response Mode requires an issuer: set Issuer")

// ErrHandlerOrder is wrapped by every error ValidateHandlerOrder returns.
var ErrHandlerOrder = errors.New("oauth2: handlers are registered in an order which does not work")
