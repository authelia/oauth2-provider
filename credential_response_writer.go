// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialResponse is the Credential Response of an immediate issuance.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
type CredentialResponse struct {
	Credentials []CredentialResponseItem `json:"credentials"`
}

// CredentialResponseItem is one issued credential of a Credential Response.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
type CredentialResponseItem struct {
	Credential string `json:"credential"`
}

// NewCredentialResponse issues one SD-JWT VC for each holder key of the request in order, or one without binding when
// the configuration does not require it. The Credential Dataset of each is collected from
// CredentialIssuerConfig.Datasets before any is issued, and the library sets 'iat'. Any failure issues nothing.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3
func (f *Fosite) NewCredentialResponse(ctx context.Context, request CredentialRequester) (response *CredentialResponse, err error) {
	if reflection.IsNil(request) {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Request is nil."))
	}

	var config *CredentialIssuerConfig

	if config, err = f.credentialIssuer(ctx); err != nil {
		return nil, err
	}

	configuration := request.GetConfiguration()
	if configuration == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Request has no credential configuration."))
	}

	keys := request.GetHolderKeys()

	switch {
	case configuration.RequiresBinding() && len(keys) == 0:
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Request for the credential configuration '%s' has no holder keys.", configuration.ID))
	case !configuration.RequiresBinding() && len(keys) != 0:
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Request for the credential configuration '%s' has holder keys but the configuration does not require binding.", configuration.ID))
	case !configuration.RequiresBinding():
		keys = []*jose.JSONWebKey{nil}
	case slices.Contains(keys, nil):
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Request for the credential configuration '%s' has a nil holder key.", configuration.ID))
	}

	var datasets []*CredentialDataset

	if datasets, err = credentialDatasets(ctx, config.Datasets, request, configuration, keys); err != nil {
		return nil, err
	}

	signer := &credentialSigningKeys{keys: config.Keys, algs: configuration.CredentialSigningAlgValuesSupported}
	c := GetClock(ctx, f.Config)
	now := c.NowUTC().Unix()

	response = &CredentialResponse{Credentials: make([]CredentialResponseItem, len(datasets))}

	for i, dataset := range datasets {
		claims := maps.Clone(dataset.Claims)
		if claims == nil {
			claims = map[string]any{}
		}

		claims[vciClaimIssuedAt] = now

		var issued *sdjwt.SDJWT

		// OpenID4VCI 1.0 Appendix A.3.
		if issued, err = sdjwtvc.Issue(ctx, signer, &sdjwtvc.Credential{
			Type:                   configuration.VCT,
			AlsoKnownAs:            dataset.AlsoKnownAs,
			Claims:                 claims,
			Disclosable:            dataset.Disclosable,
			HolderKey:              keys[i],
			Decoys:                 dataset.Decoys,
			AllowMissingStatusList: dataset.AllowMissingStatusList,
			Clock:                  c,
		}); err != nil {
			return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The credential at index %d could not be issued: %s.", i, err))
		}

		response.Credentials[i] = CredentialResponseItem{Credential: issued.String()}
	}

	return response, nil
}

// credentialDatasets returns the Credential Dataset of each credential, one for each holder key.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.2
func credentialDatasets(ctx context.Context, provider CredentialDatasetProvider, request CredentialRequester, configuration *CredentialConfiguration, keys []*jose.JSONWebKey) (datasets []*CredentialDataset, err error) {
	datasets = make([]*CredentialDataset, len(keys))

	for i, key := range keys {
		if datasets[i], err = provider.GetCredentialDataset(ctx, request, configuration, key, i); err != nil {
			if _, ok := AsRFC6749Error(err); ok {
				return nil, err
			}

			return nil, errorsx.WithStack(ErrCredentialRequestDenied.WithWrap(err).WithDebugError(err))
		}

		if datasets[i] == nil {
			return nil, errorsx.WithStack(ErrServerError.WithDebugf("The credential dataset provider returned no dataset for the credential at index %d.", i))
		}
	}

	return datasets, nil
}

// credentialSigningKeys restricts the issuer key to the credential signing algorithms the configuration advertises.
type credentialSigningKeys struct {
	keys sdjwtvc.IssuerKeyProvider
	algs []string
}

// GetCredentialSigningKey implements sdjwtvc.IssuerKeyProvider.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func (k *credentialSigningKeys) GetCredentialSigningKey(ctx context.Context, vct string) (key any, alg jose.SignatureAlgorithm, chain []*x509.Certificate, err error) {
	if key, alg, chain, err = k.keys.GetCredentialSigningKey(ctx, vct); err != nil {
		return nil, "", nil, err
	}

	if len(k.algs) != 0 && !slices.Contains(k.algs, string(alg)) {
		return nil, "", nil, fmt.Errorf("the algorithm '%s' is not one of the advertised credential signing algorithms '%s'", alg, strings.Join(k.algs, "', '"))
	}

	return key, alg, chain, nil
}
