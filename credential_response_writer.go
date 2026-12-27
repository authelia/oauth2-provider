// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialResponse is the Credential Response, or the Deferred Credential Response. It carries either the issued
// credentials or, when issuance is deferred, a 'transaction_id' with its polling 'interval' in seconds.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.2
type CredentialResponse struct {
	Credentials    []CredentialResponseItem `json:"credentials,omitempty"`
	TransactionID  string                   `json:"transaction_id,omitempty"`
	Interval       int64                    `json:"interval,omitempty"`
	NotificationID string                   `json:"notification_id,omitempty"`

	// encrypted is the body encrypted by NewDeferredCredentialResponse before its side effects, written as is.
	encrypted []byte
}

// MarshalJSON implements [json.Marshaler]. It returns an error unless the response carries exactly one of
// 'credentials' and 'transaction_id', a positive 'interval' with and only with a 'transaction_id', and a
// 'notification_id' only with 'credentials'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
func (r CredentialResponse) MarshalJSON() (data []byte, err error) {
	deferred := r.TransactionID != ""

	switch {
	case deferred == (len(r.Credentials) != 0):
		return nil, errors.New("the credential response must carry exactly one of 'credentials' and 'transaction_id'")
	case deferred && r.Interval <= 0:
		return nil, errors.New("the credential response 'interval' must be positive with a 'transaction_id'")
	case !deferred && r.Interval != 0:
		return nil, errors.New("the credential response 'interval' must not be used with 'credentials'")
	case deferred && r.NotificationID != "":
		return nil, errors.New("the credential response 'notification_id' must not be used without 'credentials'")
	}

	type response CredentialResponse

	return json.Marshal(response(r))
}

// CredentialResponseItem is one issued credential of a Credential Response.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
type CredentialResponseItem struct {
	Credential string `json:"credential"`
}

// NewCredentialResponse issues one SD-JWT VC for each holder key of the request in order, or one without binding when
// the configuration does not require it. The Credential Dataset of each is collected from
// CredentialIssuerConfig.Datasets before any is issued, and the library sets 'iat'. Any failure issues nothing. When a
// dataset is pending the whole request is deferred: a transaction bound to the request ID of the access token is
// stored and the response carries its 'transaction_id'. When notifications are enabled a response with credentials
// carries a 'notification_id' bound to the request ID of the access token.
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

	var keys []*jose.JSONWebKey

	if keys, err = credentialIssuanceKeys(configuration, request.GetHolderKeys()); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-2.3.3: An operation must succeed as a whole or not at all. All the data is collected before a
	// credential is issued.
	datasets, err := collectCredentialDatasets(keys, func(key *jose.JSONWebKey, index int) (*CredentialDataset, error) {
		return config.Datasets.GetCredentialDataset(ctx, request, configuration, key, index)
	})

	// OpenID4VCI 1.0 Section 8.3.
	if interval, pending := credentialIssuancePendingInterval(err); pending {
		return f.deferCredentialRequest(ctx, config, request, configuration, interval)
	}

	if err != nil {
		return nil, err
	}

	response = &CredentialResponse{}

	if response.Credentials, err = f.issueCredentials(ctx, config, configuration, keys, datasets); err != nil {
		return nil, err
	}

	var requestID, subject string

	if ar := request.GetAccessRequester(); !reflection.IsNil(ar) {
		requestID = ar.GetID()

		if session := ar.GetSession(); !reflection.IsNil(session) {
			subject = session.GetSubject()
		}
	}

	// OpenID4VCI 1.0 Section 8.3.
	if response.NotificationID, err = f.newCredentialNotificationID(ctx, config, requestID, subject, configuration.ID); err != nil {
		return nil, err
	}

	return response, nil
}

// credentialIssuanceKeys returns the holder key of each credential, or a single nil key when the configuration does
// not require binding.
func credentialIssuanceKeys(configuration *CredentialConfiguration, keys []*jose.JSONWebKey) ([]*jose.JSONWebKey, error) {
	switch {
	// ASVS v5.0.0-16.5.3: Errors must fail closed. A credential which must be bound to a key is not issued without one.
	case configuration.RequiresBinding() && len(keys) == 0:
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Request for the credential configuration '%s' has no holder keys.", configuration.ID))
	case !configuration.RequiresBinding() && len(keys) != 0:
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Request for the credential configuration '%s' has holder keys but the configuration does not require binding.", configuration.ID))
	case !configuration.RequiresBinding():
		return []*jose.JSONWebKey{nil}, nil
	// ASVS v5.0.0-16.5.3: Errors must fail closed. A credential is not issued for a missing key.
	case slices.Contains(keys, nil):
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Request for the credential configuration '%s' has a nil holder key.", configuration.ID))
	default:
		return keys, nil
	}
}

// collectCredentialDatasets returns the Credential Dataset of each credential, one for each holder key. It stops at
// the first error: one which defers issuance or is an *RFC6749Error is returned as is, and any other is returned as
// ErrCredentialRequestDenied.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.2
func collectCredentialDatasets(keys []*jose.JSONWebKey, get func(key *jose.JSONWebKey, index int) (*CredentialDataset, error)) (datasets []*CredentialDataset, err error) {
	datasets = make([]*CredentialDataset, len(keys))

	for i, key := range keys {
		if datasets[i], err = get(key, i); err != nil {
			if errors.Is(err, ErrCredentialIssuancePending) {
				return nil, err
			}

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

// issueCredentials issues one SD-JWT VC for each Credential Dataset, bound to the holder key at the same index. A
// dataset which sets StatusID is given its own Status List entry before it is signed.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1
func (f *Fosite) issueCredentials(ctx context.Context, config *CredentialIssuerConfig, configuration *CredentialConfiguration, keys []*jose.JSONWebKey, datasets []*CredentialDataset) (items []CredentialResponseItem, err error) {
	signer := &credentialSigningKeys{keys: config.Keys, algs: configuration.CredentialSigningAlgValuesSupported}
	c := GetClock(ctx, f.Config)
	now := c.NowUTC().Unix()

	var storage CredentialStatusStorage

	if storage, err = f.credentialStatusStorage(config, datasets); err != nil {
		return nil, err
	}

	items = make([]CredentialResponseItem, len(datasets))

	for i, dataset := range datasets {
		claims := maps.Clone(dataset.Claims)
		if claims == nil {
			claims = map[string]any{}
		}

		// ASVS v5.0.0-15.3.3: Fields must only be set where intended. The issuance time is always that of the server.
		claims[vciClaimIssuedAt] = now

		if dataset.StatusID != "" {
			var reference *statuslist.Reference

			if reference, err = f.allocateCredentialStatus(ctx, config.Status, storage, dataset.StatusID); err != nil {
				return nil, err
			}

			// Token Status List Section 6.2.
			claims[sdjwtvc.ClaimStatus] = reference.Claim()
		}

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

		items[i] = CredentialResponseItem{Credential: issued.String()}
	}

	return items, nil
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

	// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may sign. The key must have an algorithm the configuration
	// permits.
	if len(k.algs) != 0 && !slices.Contains(k.algs, string(alg)) {
		return nil, "", nil, fmt.Errorf("the algorithm '%s' is not one of the advertised credential signing algorithms '%s'", alg, strings.Join(k.algs, "', '"))
	}

	return key, alg, chain, nil
}
