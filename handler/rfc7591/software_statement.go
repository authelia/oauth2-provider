// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"

	josejwt "authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

type softwareStatementConfig interface {
	oauth2.RFC7591ClientRegistrationPolicyProvider
	oauth2.JWKSFetcherStrategyProvider
	oauth2.ClientJWKSFetcherStrategyProvider
	oauth2.GrantAssertionAlgorithmsProvider
}

func applySoftwareStatement(ctx context.Context, config softwareStatementConfig, limiter *jwksRefreshLimiter, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata == nil {
		return nil
	}

	metadata.SoftwareStatementMembers = nil

	if metadata.SoftwareStatement == "" {
		return nil
	}

	statement := metadata.SoftwareStatement

	if strings.Count(statement, ".") != 2 {
		return errInvalidSoftwareStatement(errors.New("the software statement is not a signed JWT"))
	}

	var approved *oauth2.RFC7591TrustedIssuer

	if approved, err = approvedSoftwareStatementIssuer(ctx, config, statement); err != nil {
		return err
	}

	strategy := &jwt.DefaultStrategy{Config: config}

	var token *jwt.Token

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.2, v5.0.0-9.1.3: The signature is verified before the contents are accepted, using
	// an algorithm on an allowlist and a key of the approved issuer.
	if token, err = strategy.Decode(ctx, statement, jwt.WithSigAlgorithm(trustedIssuerSigningAlgs(ctx, config)...), jwt.WithKeyFunc(jwksKeyFunc(config, limiter, approved.JSONWebKeysURI))); err != nil {
		if failure, ok := isKeySourceFailure(err); ok {
			return errKeySourceFailure(failure, "The keys of the software statement issuer could not be retrieved.")
		}

		return errInvalidSoftwareStatement(err)
	}

	// ASVS v5.0.0-9.2.2: A token must be the correct type. The 'typ' must be 'software-statement+jwt' unless configured
	// otherwise.
	if err = token.Valid(
		jwt.ValidateTypes(config.GetRFC7591SoftwareStatementJWTValidationHeaderAllowTypes(ctx)...),
		jwt.ValidateAllowEmptyType(config.GetRFC7591SoftwareStatementJWTValidationHeaderAllowEmptyType(ctx)),
	); err != nil {
		return errInvalidSoftwareStatement(err)
	}

	// ASVS v5.0.0-9.2.1: A token is only accepted within its validity time span, when it has one.
	if err = token.Claims.Valid(jwt.ValidateTimeFunc(oauth2.GetClock(ctx, config).NowUTC), jwt.ValidateIssuer(approved.Issuer)); err != nil {
		return errInvalidSoftwareStatement(err)
	}

	claims := token.Claims.ToMapClaims()

	if config.GetRFC7591SoftwareStatementRequireSoftwareID(ctx) {
		if id, ok := claims[consts.ClientMetadataSoftwareID].(string); !ok || id == "" {
			return errInvalidSoftwareStatement(errors.New("the software statement does not have a 'software_id' claim"))
		}
	}

	return applySoftwareStatementClaims(metadata, claims)
}

func applyStoredSoftwareStatement(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	metadata.SoftwareStatementMembers = nil

	var parsed *josejwt.JSONWebToken

	if parsed, err = josejwt.ParseSigned(metadata.SoftwareStatement, slices.Concat(jwt.SignatureAlgorithms, jwt.MLDSASignatureAlgorithms)); err != nil {
		return errInvalidSoftwareStatement(err)
	}

	claims := jwt.MapClaims{}

	if err = parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return errInvalidSoftwareStatement(err)
	}

	return applySoftwareStatementClaims(metadata, claims)
}

func isStoredSoftwareStatement(stored, metadata *oauth2.ClientRegistrationMetadata) bool {
	// ASVS v5.0.0-9.1.1: The signature is verified before the contents are accepted. It is only skipped for a statement
	// identical to the stored one, which was verified when it was registered.
	return metadata.SoftwareStatement != "" && metadata.SoftwareStatement == stored.SoftwareStatement && len(stored.SoftwareStatementMembers) != 0
}

func applySoftwareStatementClaims(metadata *oauth2.ClientRegistrationMetadata, claims jwt.MapClaims) (err error) {
	var (
		merged  *oauth2.ClientRegistrationMetadata
		members []string
	)

	if merged, members, err = mergeSoftwareStatement(metadata, claims); err != nil {
		return errInvalidSoftwareStatement(err)
	}

	merged.SoftwareStatement = metadata.SoftwareStatement
	merged.SoftwareStatementMembers = members

	*metadata = *merged

	return nil
}

func retainPresentSoftwareStatementMembers(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if len(metadata.SoftwareStatementMembers) == 0 {
		return nil
	}

	var data []byte

	if data, err = json.Marshal(metadata); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	values := map[string]any{}

	if err = json.Unmarshal(data, &values); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	preserveEmptyMetadataArrays(metadata, values)

	metadata.SoftwareStatementMembers = slices.DeleteFunc(metadata.SoftwareStatementMembers, func(name string) bool {
		_, present := values[name]

		return !present
	})

	if len(metadata.SoftwareStatementMembers) == 0 {
		metadata.SoftwareStatementMembers = nil
	}

	return nil
}

func approvedSoftwareStatementIssuer(ctx context.Context, config softwareStatementConfig, statement string) (approved *oauth2.RFC7591TrustedIssuer, err error) {
	var parsed *josejwt.JSONWebToken

	if parsed, err = josejwt.ParseSigned(statement, slices.Concat(jwt.SignatureAlgorithms, jwt.MLDSASignatureAlgorithms)); err != nil {
		return nil, errInvalidSoftwareStatement(err)
	}

	var claims struct {
		Issuer string `json:"iss"`
	}

	if err = parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil, errInvalidSoftwareStatement(err)
	}

	if claims.Issuer == "" {
		return nil, errInvalidSoftwareStatement(errors.New("the software statement does not have an 'iss' claim"))
	}

	for _, issuer := range config.GetRFC7591SoftwareStatementIssuers(ctx) {
		// ASVS v5.0.0-9.1.3: Keys are from trusted sources. Only an approved issuer is accepted, and its key set
		// location is configured rather than taken from the token.
		if issuer.Issuer == "" || issuer.JSONWebKeysURI == "" || issuer.Issuer != claims.Issuer {
			continue
		}

		return &issuer, nil
	}

	return nil, errorsx.WithStack(oauth2.ErrUnapprovedSoftwareStatement.WithHintf("The software statement issuer '%s' is not approved.", claims.Issuer))
}

func mergeSoftwareStatement(metadata *oauth2.ClientRegistrationMetadata, claims jwt.MapClaims) (merged *oauth2.ClientRegistrationMetadata, members []string, err error) {
	var data []byte

	if data, err = json.Marshal(metadata); err != nil {
		return nil, nil, err
	}

	values := map[string]any{}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	if err = decoder.Decode(&values); err != nil {
		return nil, nil, err
	}

	preserveEmptyMetadataArrays(metadata, values)

	for name := range claims {
		// ASVS v5.0.0-15.3.3: Mass assignment is prevented. Claims of the statement which are not client metadata can
		// not set a member.
		if slices.Contains(softwareStatementExcludedClaims, name) {
			continue
		}

		// A registered parameter is only replaced by a claim with its exact name.
		maps.DeleteFunc(values, func(key string, _ any) bool {
			_, unregistered := metadata.Extra[key]

			// ASVS v5.0.0-1.5.3: Parsers must agree on the same data. A member which differs only by case is removed,
			// so it can not override that of the statement.
			return key == name || (unregistered && strings.EqualFold(key, name))
		})

		members = append(members, name)
	}

	slices.Sort(members)

	for _, name := range members {
		values[name] = claims[name]
	}

	if data, err = json.Marshal(values); err != nil {
		return nil, nil, err
	}

	merged = &oauth2.ClientRegistrationMetadata{}

	if err = json.Unmarshal(data, merged); err != nil {
		return nil, nil, err
	}

	return merged, members, nil
}

func preserveEmptyMetadataArrays(metadata *oauth2.ClientRegistrationMetadata, values map[string]any) {
	fields := reflect.ValueOf(metadata).Elem()

	for i := range fields.NumField() {
		field := fields.Field(i)

		if field.Kind() != reflect.Slice || field.IsNil() || field.Len() != 0 {
			continue
		}

		if name, _, _ := strings.Cut(fields.Type().Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			values[name] = []any{}
		}
	}
}

func errInvalidSoftwareStatement(err error) error {
	return errorsx.WithStack(oauth2.ErrInvalidSoftwareStatement.WithHint("The software statement could not be validated.").WithWrap(err).WithDebugError(err))
}
