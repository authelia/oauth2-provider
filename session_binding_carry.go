// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"authelia.com/provider/oauth2/x/errorsx"
)

// carrySessionBinding copies the proof-of-possession bindings and the grant management fields recorded when a request
// was made onto the session that replaces its session when the end user decides it. A restored binding wins over one
// the replacement already carries, as it is the key the client committed to with 'dpop_jkt'. The grant management fields
// describe one grant, so those of restored are carried together, including any which is empty.
func carrySessionBinding(restored, session Session) {
	if restored == nil || session == nil {
		return
	}

	if from, ok := restored.(DPoPBoundSession); ok {
		if to, ok := session.(DPoPBoundSession); ok {
			if jkt := from.GetDPoPJWKThumbprint(); jkt != "" {
				to.SetDPoPJWKThumbprint(jkt)
			}

			if jkt := from.GetRequestedDPoPJWKThumbprint(); jkt != "" {
				to.SetRequestedDPoPJWKThumbprint(jkt)
			}

			if jwk := from.GetDPoPPublicKeyJWK(); len(jwk) != 0 {
				to.SetDPoPPublicKeyJWK(jwk)
			}

			if from.GetOIDCKeyBindingGranted() {
				to.SetOIDCKeyBindingGranted(true)
			}
		}
	}

	if from, ok := restored.(MTLSBoundSession); ok {
		if to, ok := session.(MTLSBoundSession); ok {
			if x5t := from.GetClientCertificateSHA256Thumbprint(); x5t != "" {
				to.SetClientCertificateSHA256Thumbprint(x5t)
			}
		}
	}

	if from, ok := restored.(ClientAttestationBoundSession); ok {
		if to, ok := session.(ClientAttestationBoundSession); ok {
			if jkt := from.GetClientAttestationJWKThumbprint(); jkt != "" {
				to.SetClientAttestationJWKThumbprint(jkt)
			}
		}
	}

	carrySessionGrantManagement(restored, session)
}

// carrySessionGrantManagement makes the grant management fields of the session those of restored, so a session which
// records a grant the request does not name is never acted on.
func carrySessionGrantManagement(restored, session Session) {
	to, ok := session.(GrantManagementSession)
	if !ok {
		return
	}

	from, ok := restored.(GrantManagementSession)
	if !ok {
		from = &DefaultSession{}
	}

	to.SetGrantID(from.GetGrantID())
	to.SetGrantManagementAction(from.GetGrantManagementAction())
	to.SetGrantPermissions(from.GetGrantPermissions().Clone())
	to.SetGrantGeneration(from.GetGrantGeneration())
	to.SetGrantApprovedAt(from.GetGrantApprovedAt())
}

func hasSessionGrantManagement(session Session) bool {
	s, ok := session.(GrantManagementSession)

	return ok && (s.GetGrantID() != "" || s.GetGrantManagementAction() != "" || s.GetGrantPermissions() != nil)
}

// hasSessionBinding reports which proof-of-possession bindings the session carries.
func hasSessionBinding(session Session) (dpop, mtls, attestation bool) {
	if s, ok := session.(DPoPBoundSession); ok {
		dpop = s.GetDPoPJWKThumbprint() != "" || s.GetRequestedDPoPJWKThumbprint() != "" || len(s.GetDPoPPublicKeyJWK()) != 0 || s.GetOIDCKeyBindingGranted()
	}

	if s, ok := session.(MTLSBoundSession); ok {
		mtls = s.GetClientCertificateSHA256Thumbprint() != ""
	}

	if s, ok := session.(ClientAttestationBoundSession); ok {
		attestation = s.GetClientAttestationJWKThumbprint() != ""
	}

	return dpop, mtls, attestation
}

// validateSessionBindingCarry requires the session which replaces restored to be able to carry each
// proof-of-possession binding and the grant management fields restored carries, so carrySessionBinding never drops
// one.
func validateSessionBindingCarry(restored, session Session) (err error) {
	dpop, mtls, attestation := hasSessionBinding(restored)

	// ASVS v5.0.0-10.4.14, v5.0.0-16.5.3: tokens must stay sender-constrained and failures be secure; a session that
	// would drop the DPoP binding is refused.
	if _, ok := session.(DPoPBoundSession); dpop && !ok {
		return errorsx.WithStack(ErrServerError.WithDebug("The request is DPoP bound but the replacement session cannot carry a DPoP binding."))
	}

	// ASVS v5.0.0-10.4.14, v5.0.0-16.5.3: tokens must stay sender-constrained and failures be secure; a session that
	// would drop the certificate binding is refused.
	if _, ok := session.(MTLSBoundSession); mtls && !ok {
		return errorsx.WithStack(ErrServerError.WithDebug("The request is certificate bound but the replacement session cannot carry a certificate binding."))
	}

	// ASVS v5.0.0-16.5.3: fail securely; a session that would drop the client attestation binding is refused.
	if _, ok := session.(ClientAttestationBoundSession); attestation && !ok {
		return errorsx.WithStack(ErrServerError.WithDebug("The request is bound to a client instance key but the replacement session cannot carry a client attestation binding."))
	}

	// ASVS v5.0.0-16.5.3: fail securely; a session that would drop the grant management fields is refused.
	if _, ok := session.(GrantManagementSession); hasSessionGrantManagement(restored) && !ok {
		return errorsx.WithStack(ErrServerError.WithDebug("The request is bound to a grant but the replacement session cannot carry the grant management fields."))
	}

	return nil
}
