// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// SectorIdentifierValidator is an oauth2.ClientRegistrationValidator implementing OpenID Connect Dynamic Client
// Registration 1.0 Section 5: when the client registers a 'sector_identifier_uri', the authorization server must
// dereference it and verify every registered 'redirect_uris' entry is present in the JSON array it returns. Unlike
// LocalValidator, this validator performs outbound HTTP.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#SectorIdentifierValidation
type SectorIdentifierValidator struct {
	config oauth2.HTTPClientProvider
}

// NewSectorIdentifierValidator returns a new *SectorIdentifierValidator.
func NewSectorIdentifierValidator(config oauth2.HTTPClientProvider) (validator *SectorIdentifierValidator) {
	return &SectorIdentifierValidator{config: config}
}

// ValidateClientRegistrationMetadata validates the 'sector_identifier_uri' metadata, if present. client is nil on a
// client registration request, and the existing client on a client configuration request; neither is consulted by
// this check, which validates the incoming metadata in isolation.
func (v *SectorIdentifierValidator) ValidateClientRegistrationMetadata(ctx context.Context, client oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.SectorIdentifierURI == "" {
		return nil
	}

	var parsed *url.URL

	if parsed, err = url.Parse(metadata.SectorIdentifierURI); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' could not be parsed as a URI.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI).WithWrap(err).WithDebugError(err))
	}

	// OpenID Connect Dynamic Client Registration 1.0 Section 5 requires 'https'. There is no loopback exception, as
	// the registrant chooses the URI.
	// ASVS v5.0.0-1.3.6, v5.0.0-12.2.1: TLS is used for all connections, and the protocol of a registrant supplied URL
	// is limited to 'https'.
	if parsed.Scheme != consts.SchemeHTTPS {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must use the 'https' scheme.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI))
	}

	// ASVS v5.0.0-15.2.2: Slow functionality must not exhaust the service. The fetch has a deadline.
	ctx, cancel := context.WithTimeout(ctx, oauth2.FetchTimeout)
	defer cancel()

	var req *http.Request

	if req, err = http.NewRequestWithContext(ctx, http.MethodGet, metadata.SectorIdentifierURI, nil); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' could not be used to construct an HTTP request.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI).WithWrap(err).WithDebugError(err))
	}

	httpClient := v.config.GetHTTPClient(ctx)
	if httpClient == nil {
		httpClient = resilient.New(resilient.WithAttemptTimeout(oauth2.DefaultFetchAttemptTimeout))
	}

	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented. Special-use addresses, such as private ones, are
	// refused while the special-use address guard is enabled.
	if httpClient, err = oauth2.SpecialUseAddressGuardHTTPClient(ctx, v.config, httpClient); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	var response *http.Response

	// Redirects are not followed, so a registrant-controlled server cannot steer the fetch to an internal address
	// (SSRF). A redirect response is rejected below by the non-200 status check.
	// ASVS v5.0.0-1.3.6, v5.0.0-15.3.2: Redirects are not followed, so the registrant can not redirect the request to
	// an internal address.
	if response, err = oauth2.HTTPClientWithoutRedirects(httpClient).Do(req); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' could not be fetched.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI).WithWrap(err).WithDebugError(err))
	}

	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' returned HTTP status code %d instead of the expected 200.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI, response.StatusCode))
	}

	var (
		body         []byte
		redirectURIs []string
	)

	// ASVS v5.0.0-15.2.2: Resource-demanding functionality is limited. No more than the maximum number of bytes is
	// read.
	if body, err = io.ReadAll(io.LimitReader(response.Body, SectorIdentifierMaxBodyBytes)); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' could not be fetched.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI).WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON is decoded strictly into a fixed type, so it can not be read
	// differently by another parser.
	if err = strictjson.Unmarshal(body, &redirectURIs); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' did not return a JSON array of redirect URI strings.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI).WithWrap(err).WithDebugError(err))
	}

	for _, redirectURI := range metadata.RedirectURIs {
		// ASVS v5.0.0-10.4.7: Registered URIs are validated. Each redirect URI must be listed by the sector identifier
		// document.
		if !slices.Contains(redirectURIs, redirectURI) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' document does not contain the '%s' value '%s'.", consts.ClientMetadataSectorIdentifierURI, consts.ClientMetadataRedirectURIs, redirectURI))
		}
	}

	return validateCIBASectorDocument(metadata, redirectURIs)
}

// validateCIBASectorDocument requires the sector identifier document of a pairwise CIBA client to list the 'jwks_uri'
// for the poll and ping modes, or the 'backchannel_client_notification_endpoint' for the push mode.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
func validateCIBASectorDocument(metadata *oauth2.ClientRegistrationMetadata, document []string) (err error) {
	if metadata.SubjectType != consts.SubjectTypePairwise {
		return nil
	}

	name, value := consts.ClientMetadataJSONWebKeysURI, metadata.JSONWebKeysURI

	switch metadata.BackChannelTokenDeliveryMode {
	case "":
		return nil
	case consts.CIBAModePush:
		name, value = consts.ClientMetadataBackChannelClientNotificationEndpoint, metadata.BackChannelClientNotificationEndpoint
	}

	// ASVS v5.0.0-10.4.7: Registered URIs are validated. The key set or notification URI must be listed by the sector
	// identifier document.
	if value != "" && !slices.Contains(document, value) {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' document does not contain the '%s' value '%s'.", consts.ClientMetadataSectorIdentifierURI, name, value))
	}

	return nil
}

var (
	_ oauth2.ClientRegistrationValidator = (*SectorIdentifierValidator)(nil)
)
