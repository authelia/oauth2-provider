// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// SecurityProfileSigningAlgValues returns the JWS algorithms the security profiles which hold the authorization server
// or the client permit, or nil when neither is held to a profile which restricts them. The FAPI 2.0 Security Profile
// permits those of FAPI2SecurityProfileSigningAlgValues and FAPI 1.0 Advanced those of FAPI1AdvancedSigningAlgValues,
// so a server or client held to both is permitted only those in both. A HAIPProfileClient is not restricted by the
// FAPI 2.0 Security Profile unless it is also a FAPI2SecurityProfileClient or the authorization server is held to it,
// as HAIP 1.0 Section 7 replaces FAPI 2.0 Security Profile Section 5.4.1 clause 1 (HAIP 1.0 Section 4).
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-7
func SecurityProfileSigningAlgValues(ctx context.Context, config any, client Client) (permitted []string) {
	fapi2 := IsFAPI2SecurityProfile(ctx, config) || isFAPI2SecurityProfileMarkedClient(client)
	fapi1 := GetFAPI1SecurityProfile(ctx, config, client) == FAPI1SecurityProfileAdvanced

	// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only allowlisted, approved algorithms may be used, and these exclude 'none',
	// HMAC and RSA PKCS#1 v1.5 when a profile applies.
	switch {
	case fapi2 && fapi1:
		return slices.DeleteFunc(slices.Clone(FAPI2SecurityProfileSigningAlgValues), func(alg string) bool { return !slices.Contains(FAPI1AdvancedSigningAlgValues, alg) })
	case fapi2:
		return slices.Clone(FAPI2SecurityProfileSigningAlgValues)
	case fapi1:
		return slices.Clone(FAPI1AdvancedSigningAlgValues)
	default:
		return nil
	}
}

// IsSecurityProfileRestrictingSigningAlgValues returns true if config holds the whole authorization server to a
// security profile which restricts the JWS algorithms, so the discovery metadata lists only those it permits.
func IsSecurityProfileRestrictingSigningAlgValues(ctx context.Context, config any) (restricted bool) {
	return SecurityProfileSigningAlgValues(ctx, config, nil) != nil
}

// FilterSecurityProfileSigningAlgValues returns the algs which SecurityProfileSigningAlgValues permits for the
// authorization server and the client, and the algs unchanged when no profile restricts them, except that 'none' is
// removed for a HAIPProfileClient.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-4
func FilterSecurityProfileSigningAlgValues(ctx context.Context, config any, client Client, algs []string) (permitted []string) {
	allowed := SecurityProfileSigningAlgValues(ctx, config, client)
	if allowed == nil {
		if IsHAIPProfileClient(client) && slices.Contains(algs, consts.JSONWebTokenAlgNone) {
			// ASVS v5.0.0-9.1.2: an allowlist must not include 'none', so it is removed for a client held to HAIP.
			return slices.DeleteFunc(slices.Clone(algs), func(alg string) bool { return alg == consts.JSONWebTokenAlgNone })
		}

		return algs
	}

	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may be used, so any the profile does not permit is removed.
	return slices.DeleteFunc(slices.Clone(algs), func(alg string) bool { return !slices.Contains(allowed, alg) })
}

// SecurityProfileEncodeOptions returns the jwt.Strategy options which make Encode refuse to issue a JWT that is unsigned
// or signed with an algorithm SecurityProfileSigningAlgValues does not permit for the authorization server and the
// client, the option which refuses only an unsigned JWT for a HAIPProfileClient no profile restricts, and nil otherwise.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-4
func SecurityProfileEncodeOptions(ctx context.Context, config any, client Client) (opts []jwt.StrategyOpt) {
	allowed := SecurityProfileSigningAlgValues(ctx, config, client)
	if allowed == nil {
		if IsHAIPProfileClient(client) {
			// ASVS v5.0.0-9.1.2: 'none' must not create a token, so an unsigned one is not issued to a client held to
			// HAIP.
			return []jwt.StrategyOpt{jwt.WithRefuseUnsigned()}
		}

		return nil
	}

	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may create a token, so one signed otherwise is not issued.
	return []jwt.StrategyOpt{jwt.WithSigAlgorithm(jwt.ToSignatureAlgorithms(allowed)...)}
}

// ResponseEncryptionEncodeOptions returns the jwt.Strategy options which make Encode refuse to encrypt the response with an
// algorithm GetResponseEncryptionAlgValues, or a content encryption algorithm GetResponseEncryptionEncValues, does not
// return for the target, as it is neither advertised nor accepted in a client registration, and nil when config is not a ResponseEncryptionAlgorithmsProvider.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func ResponseEncryptionEncodeOptions(ctx context.Context, config any, target ResponseEncryptionTarget) (opts []jwt.StrategyOpt) {
	provider, ok := config.(ResponseEncryptionAlgorithmsProvider)
	if !ok {
		return nil
	}

	// ASVS v5.0.0-11.3.2: only approved ciphers may be used, so a response is only encrypted with the configured
	// algorithms.
	return []jwt.StrategyOpt{
		jwt.WithKeyAlgorithm(append([]jose.KeyAlgorithm{}, jwt.ToKeyAlgorithms(provider.GetResponseEncryptionAlgValues(ctx, target))...)...),
		jwt.WithContentEncryption(append([]jose.ContentEncryption{}, jwt.ToContentEncryptions(provider.GetResponseEncryptionEncValues(ctx, target))...)...),
	}
}

// IDTokenValidationClientOpts returns the IDTokenValidationOpt which validate an ID Token received in a request of the
// client: the clock skew of GetJWTClockSkew when config is a JWTClockSkewProvider, a clock skew of at least
// FAPI2SecurityProfileMinimumClockSkew when config holds the whole authorization server to the FAPI 2.0 Security
// Profile or the client is held to it, and the algorithms of SecurityProfileSigningAlgValues when a profile restricts
// them.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
func IDTokenValidationClientOpts(ctx context.Context, config any, client Client) (opts []IDTokenValidationOpt) {
	var skew time.Duration

	if p, ok := config.(JWTClockSkewProvider); ok {
		skew = p.GetJWTClockSkew(ctx)
	}

	// ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, give or take the configured clock
	// skew.
	opts = append(opts, WithIDTokenClock(GetClock(ctx, config)), WithIDTokenClockSkew(fapi2ClockSkew(IsFAPI2SecurityProfile(ctx, config) || IsFAPI2SecurityProfileClient(client), skew)))

	if algs := SecurityProfileSigningAlgValues(ctx, config, client); algs != nil {
		// ASVS v5.0.0-9.1.2: only allowlisted algorithms may verify a token, being those of the profile which applies.
		opts = append(opts, WithIDTokenSigningAlgValues(algs...))
	}

	return opts
}

// IsSecurityProfileHeld returns true if config holds the whole authorization server, or any of the clients is held, to
// the FAPI 2.0 Security Profile or a FAPI 1.0 profile. Each requires a protected resource to refuse an access token in
// the URI query and to verify that it is not revoked.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.4
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-6.2.1
func IsSecurityProfileHeld(ctx context.Context, config any, clients ...Client) (held bool) {
	return heldSecurityProfileName(ctx, config, clients...) != ""
}

// heldSecurityProfileName names the FAPI 2.0 Security Profile if config or any of the clients is held to it, otherwise
// the strictest FAPI 1.0 profile held, or returns an empty value when none is held.
func heldSecurityProfileName(ctx context.Context, config any, clients ...Client) (name string) {
	if IsFAPI2SecurityProfile(ctx, config) || slices.ContainsFunc(clients, IsFAPI2SecurityProfileClient) {
		return profileNameFAPI2
	}

	profile := GetFAPI1SecurityProfile(ctx, config, nil)

	for _, client := range clients {
		profile = max(profile, GetFAPI1SecurityProfile(ctx, nil, client))
	}

	if profile == FAPI1SecurityProfileNone {
		return ""
	}

	return profile.String()
}
