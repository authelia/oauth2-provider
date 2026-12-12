// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
)

const (
	fapiCIBADocument                     = "FAPI-CIBA Profile"
	fapiCIBASectionAuthorizationServer   = "4.1.1"
	fapiCIBASectionTLSAndJOSE            = "5.6"
	fapiCIBAMaximumSignedRequestLifetime = 60 * time.Minute
)

// ApplyFAPICIBAProfile applies the FAPI-CIBA profile (editor's copy 2026-11-18) on top of ApplyFAPI2SecurityProfile,
// which must be applied first. It removes the push token delivery mode and adds the poll mode, requires a
// 'binding_message' unless the request carries authorization details of a type which identifies a unique
// authorization context, bounds a signed authentication request to a lifetime of at most 60 minutes, requires the
// issuer as the sole client assertion audience at the backchannel authentication endpoint, and disables
// EnableRSA15KeyManagement and removes the RSA1_5 JWE algorithm from every response encryption, client assertion
// decryption and request object decryption algorithm list. A value already within the profile is kept. The profile
// takes its TLS and JWS/JWE requirements from the FAPI 2.0 Security Profile, so the JWS algorithms are those
// ApplyFAPI2SecurityProfile permits; the FAPI 2.0 Security Profile requires adherence to RFC 8725, which says to avoid
// the RSA1_5 JWE algorithm.
//
// It does not register handlers or require 'request_context', which the profile leaves optional, so
// ValidateFAPICIBAProfile must still be called once the provider is composed.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-5.6
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
// See: https://www.rfc-editor.org/rfc/rfc8725#section-3.2
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
func ApplyFAPICIBAProfile(config *oauth2.Config) {
	modes := slices.DeleteFunc(slices.Clone(config.CIBATokenDeliveryModes), func(mode string) bool {
		return mode == consts.CIBAModePush
	})

	switch {
	case len(modes) == 0:
		modes = append(modes, consts.CIBAModePoll, consts.CIBAModePing)
	case !slices.Contains(modes, consts.CIBAModePoll):
		modes = append(modes, consts.CIBAModePoll)
	}

	config.CIBATokenDeliveryModes = modes
	config.CIBADisableBindingMessageRequirement = false
	config.CIBARequireSingleAudienceAssertion = true

	if config.CIBASignedRequestMaximumLifetime <= 0 || config.CIBASignedRequestMaximumLifetime > fapiCIBAMaximumSignedRequestLifetime {
		config.CIBASignedRequestMaximumLifetime = fapiCIBAMaximumSignedRequestLifetime
	}

	config.EnableRSA15KeyManagement = false

	config.ClientAssertionEncryptionAlgValues = fapiCIBAWithoutRSA15(config.ClientAssertionEncryptionAlgValues)
	config.RequestObjectEncryptionAlgValues = fapiCIBAWithoutRSA15(config.RequestObjectEncryptionAlgValues)

	for target, algs := range config.ResponseEncryptionAlgValues {
		config.ResponseEncryptionAlgValues[target] = fapiCIBAWithoutRSA15(algs)
	}
}

// ValidateFAPICIBAProfile returns an error joining every way the configuration and the handlers registered with it fail
// the authorization server requirements of the FAPI-CIBA profile on a FAPI 2.0 base, including those
// ValidateFAPI2SecurityProfile returns, or nil when they meet them. Call it once the provider is composed. It does not
// check the clients, which must be confidential, register the poll or ping token delivery mode and not waive the
// 'binding_message' requirement through oauth2.CIBABindingMessageClient. The signing strategies are checked as
// ValidateFAPI2SecurityProfile checks them, so pass the strategy given to Compose as one of strategies.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
func ValidateFAPICIBAProfile(ctx context.Context, config oauth2.Configurator, strategies ...any) (err error) {
	v := &fapi2Violations{document: fapiCIBADocument}

	if err = ValidateFAPI2SecurityProfile(ctx, config, strategies...); err != nil {
		v.fail(fapiCIBASectionAuthorizationServer, "the FAPI 2.0 Security Profile requirements must be met, but they are not")
		v.errs = append(v.errs, err)
	}

	v.cibaAuthorizationServer(ctx, config)
	v.cibaEncryptionAlgorithms(ctx, config)

	return errors.Join(v.errs...)
}

func (v *fapi2Violations) cibaAuthorizationServer(ctx context.Context, config oauth2.Configurator) {
	if methods := oauth2.SupportedEndpointAuthMethods(ctx, config, oauth2.ClientAuthEndpointBackChannelAuthentication); slices.Contains(methods, consts.ClientAuthMethodNone) {
		v.fail(fapiCIBASectionAuthorizationServer, "only confidential clients may be supported, but the %s endpoint accepts the client authentication method '%s'", oauth2.ClientAuthEndpointBackChannelAuthentication, consts.ClientAuthMethodNone)
	}

	if !config.GetCIBARequireBindingMessage(ctx) {
		v.fail(fapiCIBASectionAuthorizationServer, "a unique authorization context or a 'binding_message' must be required, but CIBADisableBindingMessageRequirement is set")
	}

	modes := config.GetCIBATokenDeliveryModes(ctx)

	if slices.Contains(modes, consts.CIBAModePush) {
		v.fail(fapiCIBASectionAuthorizationServer, "the push token delivery mode must not be supported, but the token delivery modes are '%s'", strings.Join(modes, "', '"))
	}

	if !slices.Contains(modes, consts.CIBAModePoll) {
		v.fail(fapiCIBASectionAuthorizationServer, "the poll token delivery mode must be supported, but the token delivery modes are '%s'", strings.Join(modes, "', '"))
	}

	if !fapi2Registered[*openid.OpenIDConnectCIBAHandler](config.GetTokenEndpointHandlers(ctx)) {
		v.fail(fapiCIBASectionAuthorizationServer, "the 'acr' claim must be returned in the ID Token when requested, but the OpenID Connect CIBA handler is not registered")
	}

	if config.GetDisableClientAssertionIssuerAudience(ctx) {
		v.fail(fapiCIBASectionAuthorizationServer, "the issuer must be the sole client assertion audience, but DisableClientAssertionIssuerAudience is set")
	}
}

func (v *fapi2Violations) cibaEncryptionAlgorithms(ctx context.Context, config oauth2.Configurator) {
	if algs := config.GetClientAssertionEncryptionAlgValues(ctx); slices.Contains(algs, string(jose.RSA1_5)) {
		v.fail(fapiCIBASectionTLSAndJOSE, "the RSA1_5 algorithm must not be used, but the client assertion encryption algorithms are '%s'", strings.Join(algs, "', '"))
	}

	if algs := config.GetRequestObjectEncryptionAlgValues(ctx); slices.Contains(algs, string(jose.RSA1_5)) {
		v.fail(fapiCIBASectionTLSAndJOSE, "the RSA1_5 algorithm must not be used, but the request object encryption algorithms are '%s'", strings.Join(algs, "', '"))
	}

	for _, target := range fapiCIBAResponseEncryptionTargets {
		if algs := config.GetResponseEncryptionAlgValues(ctx, target); slices.Contains(algs, string(jose.RSA1_5)) {
			v.fail(fapiCIBASectionTLSAndJOSE, "the RSA1_5 algorithm must not be used, but the %s response encryption algorithms are '%s'", target, strings.Join(algs, "', '"))
		}
	}
}

var fapiCIBAResponseEncryptionTargets = []oauth2.ResponseEncryptionTarget{
	oauth2.ResponseEncryptionTargetIDToken,
	oauth2.ResponseEncryptionTargetUserInfo,
	oauth2.ResponseEncryptionTargetAuthorization,
	oauth2.ResponseEncryptionTargetIntrospection,
	oauth2.ResponseEncryptionTargetAccessToken,
}

// fapiCIBAWithoutRSA15 removes RSA1_5 from a configured list, returning nil so the defaults apply when nothing remains.
func fapiCIBAWithoutRSA15(algs []string) []string {
	if algs = slices.DeleteFunc(slices.Clone(algs), func(alg string) bool { return alg == string(jose.RSA1_5) }); len(algs) == 0 {
		return nil
	}

	return algs
}
