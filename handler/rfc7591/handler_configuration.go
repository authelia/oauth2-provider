// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/randx"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ClientConfigurationHandler implements oauth2.RFC7592ClientConfigurationEndpointHandler, RFC 7592's client
// configuration endpoint. It dispatches on the requester's HTTP method between reading (GET), replacing (PUT), and
// deleting (DELETE) a client.
type ClientConfigurationHandler struct {
	// Store persists the registered client and the registration access token's session.
	Store Storage

	// Strategy mints the client registration access tokens this handler issues.
	Strategy ClientRegistrationTokenStrategy

	// Config supplies the client registration strategy, validators, endpoint URL, and token entropy this handler
	// needs.
	Config Configurator

	jwksRefreshes jwksRefreshLimiter
}

// HandleRFC7592ClientConfigurationEndpointRequest implements oauth2.RFC7592ClientConfigurationEndpointHandler. It
// returns oauth2.ErrRequestUnauthorized and deletes the presented registration access token's session when the client
// does not exist, per RFC 7592 Sections 2.1 to 2.3, and oauth2.ErrInvalidRequest for a method other than GET, PUT, or
// DELETE. A failure of the store to look the client up is reported as the failure, as
// oauth2.IntrospectionServerFailure classifies it, and the session is kept.
func (h *ClientConfigurationHandler) HandleRFC7592ClientConfigurationEndpointRequest(ctx context.Context, requester oauth2.ClientConfigurationRequester, responder oauth2.ClientConfigurationResponder) (err error) {
	id := requester.GetClientID()

	var client oauth2.Client

	if client, err = h.Store.GetClient(ctx, id); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
			if signature := requester.GetSignature(); signature != "" {
				_ = h.Store.DeleteClientRegistrationTokenSession(ctx, signature)
			}

			return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithHint("The client does not exist.").WithWrap(err).WithDebugError(err))
		}

		if failure, ok := oauth2.IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	switch requester.GetMethod() {
	case http.MethodGet:
		return h.read(ctx, client, responder)
	case http.MethodPut:
		return h.update(ctx, id, client, requester, responder)
	case http.MethodDelete:
		return h.delete(ctx, id, requester, responder)
	default:
		// ASVS v5.0.0-4.1.4: Only HTTP methods which are supported may be used. Any other than GET, PUT and DELETE is
		// refused.
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The client configuration endpoint does not support the '%s' method.", requester.GetMethod()).WithCode(http.StatusMethodNotAllowed))
	}
}

// read implements the GET case: it renders the client's current metadata, status 200. The 'client_secret' is
// included only when the client exposes one in plaintext; a hashed-secret store simply omits it. The presented
// registration access token is deliberately not re-emitted: only its signature reaches this handler (see
// DefaultEndpointAuthStrategy), and a signature cannot be turned back into the token it was derived from.
func (h *ClientConfigurationHandler) read(ctx context.Context, client oauth2.Client, responder oauth2.ClientConfigurationResponder) (err error) {
	strategy := h.Config.GetRFC7591ClientRegistrationStrategy(ctx)
	if strategy == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("No RFC 7591 client registration strategy is configured."))
	}

	var metadata *oauth2.ClientRegistrationMetadata

	if metadata, err = strategy.MetadataFromClient(ctx, client); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	// Load-bearing here, unlike the registration and update paths: this client may have been registered while a
	// feature was enabled and read back after it was disabled, and nothing else filters it.
	if err = metadataStrategy(ctx, h.Config).FilterClientRegistrationMetadata(ctx, client, metadata); err != nil {
		return err
	}

	id := client.GetID()

	responder.SetMetadata(metadata)
	responder.SetClientID(id)
	responder.SetRegistrationClientURI(ClientConfigurationURL(h.Config.GetRFC7591ClientRegistrationEndpointURL(ctx), id))

	if secret, ok, serr := client.GetClientSecretPlainText(); serr == nil && ok {
		responder.SetClientSecret(string(secret))
	}

	setRegistrationTimes(client, responder)

	responder.SetStatusCode(http.StatusOK)

	return nil
}

// setRegistrationTimes reports the RFC 7591 Section 3.2.1 registration bookkeeping values for client. Both are read
// from the client rather than recomputed: 'client_id_issued_at' records when the identifier was issued, and
// 'client_secret_expires_at' is enforced by CompareClientSecret, so reporting a zero here would tell the client its
// secret does not expire when it does.
func setRegistrationTimes(client oauth2.Client, responder oauth2.ClientConfigurationResponder) {
	if issued, ok := client.(oauth2.ClientIDIssuedAtClient); ok {
		responder.SetClientIDIssuedAt(issued.GetClientIDIssuedAt())
	}

	if expiring, ok := client.(oauth2.ExpiringClientSecretClient); ok {
		responder.SetClientSecretExpiresAt(expiring.GetClientSecretExpiresAt())
	}
}

// update implements the PUT case, RFC 7592 Section 2.2's full replacement semantics. The replacement registration
// access token is minted before the old one's session is deleted, so a failed mint leaves the client holding a working
// token.
//
// A client with no client secret whose 'token_endpoint_auth_method' is replaced by one other than 'none' is issued a
// client secret as at registration, expiring after GetRFC7591ClientSecretLifespan from the update when that is set.
//
// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.2
//
//nolint:gocyclo
func (h *ClientConfigurationHandler) update(ctx context.Context, id string, client oauth2.Client, requester oauth2.ClientConfigurationRequester, responder oauth2.ClientConfigurationResponder) (err error) {
	strategy := h.Config.GetRFC7591ClientRegistrationStrategy(ctx)
	if strategy == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("No RFC 7591 client registration strategy is configured."))
	}

	metadata := requester.GetMetadata()

	// A PUT must carry metadata; GetMetadata is nil for GET and DELETE.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.2
	if metadata == nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHint("The request did not contain any client metadata."))
	}

	var stored *oauth2.ClientRegistrationMetadata

	if stored, err = strategy.MetadataFromClient(ctx, client); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if isStoredSoftwareStatement(stored, metadata) {
		err = applyStoredSoftwareStatement(metadata)
	} else {
		err = applySoftwareStatement(ctx, h.Config, &h.jwksRefreshes, metadata)
	}

	if err != nil {
		return err
	}

	filter := metadataStrategy(ctx, h.Config)

	if err = filter.FilterClientRegistrationMetadata(ctx, client, metadata); err != nil {
		return err
	}

	if err = h.checkClientIDAndSecret(ctx, id, client, metadata); err != nil {
		return err
	}

	dropUnrecognizedMetadata(ctx, h.Config, metadata)

	// ASVS v5.0.0-10.4.7: Client metadata is validated. An update is held to the same rules as a registration.
	for _, validator := range validators(ctx, h.Config) {
		if err = validator.ValidateClientRegistrationMetadata(ctx, client, metadata); err != nil {
			return err
		}
	}

	authenticated := requester.GetAuthenticatedRequester()

	var policy *RegistrationPolicy

	if policy, _, err = registrationPolicy(ctx, h.Config, authenticated); err != nil {
		return err
	}

	// A management token minted under a registration policy is bounded by the policy alone, as at registration; a
	// registration scope stays unobtainable either way. 'max_registrations' is never consulted on update.
	// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. An update can not exceed what the registration
	// access token was granted.
	if err = checkMetadataCeiling(ctx, h.Config, policy, authenticated, metadata); err != nil {
		return err
	}

	if err = retainPresentSoftwareStatementMembers(metadata); err != nil {
		return err
	}

	var secret oauth2.ClientSecret

	if metadata.TokenEndpointAuthMethod != consts.ClientAuthMethodNone && client.GetClientSecret() == nil {
		var secretSeq []rune

		// ASVS v5.0.0-11.5.1: Values which must not be guessable are from a CSPRNG with at least 128 bits of entropy.
		// The default is 32 alphanumeric characters, which is about 190 bits.
		if secretSeq, err = randx.RuneSequence(h.Config.GetTokenEntropy(ctx), randx.AlphaNum); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		}

		// DEFAULT MISS ASVS v5.0.0-11.4.2: Client secrets should be stored using a password hash. The strategy is given
		// the secret in plaintext, and the default strategy stores it as is. A custom ClientRegistrationStrategy can
		// hash it.
		secret = oauth2.NewPlainTextClientSecret(string(secretSeq))
	}

	var patched oauth2.Client

	if patched, err = strategy.PatchClient(ctx, client, secret, metadata); err != nil {
		return err
	}

	if lifespan := h.Config.GetRFC7591ClientSecretLifespan(ctx); lifespan > 0 && secret != nil {
		if registered, ok := patched.(*oauth2.DefaultRegisteredClient); ok {
			// ASVS v5.0.0-13.3.4: Secrets are configured to expire. This applies when RFC7591ClientSecretLifespan is
			// set, which is not the default.
			registered.ClientSecretExpiresAt = oauth2.GetClock(ctx, h.Config).NowUTC().Add(lifespan)
		}
	}

	// The response metadata is built before anything is persisted, so a failure leaves the client and its tokens as they
	// were.
	var responseMetadata *oauth2.ClientRegistrationMetadata

	if responseMetadata, err = strategy.MetadataFromClient(ctx, patched); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if err = filter.FilterClientRegistrationMetadata(ctx, patched, responseMetadata); err != nil {
		return err
	}

	if err = h.Store.UpdateClient(ctx, id, patched); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	registrationClientURI := ClientConfigurationURL(h.Config.GetRFC7591ClientRegistrationEndpointURL(ctx), id)

	var token string

	if policy != nil {
		token, err = NewClientManagementTokenWithPolicy(ctx, h.Strategy, h.Store, h.Config, patched, policy.WithoutMaxRegistrations())
	} else {
		grantable := oauth2.Arguments(nil)
		grantableAudience := oauth2.Arguments(nil)
		grantableResource := oauth2.Arguments(nil)

		// The authenticated requester carries the client registration token's own grant; a custom
		// oauth2.ClientRegistrationEndpointAuthStrategy must honor the same contract.
		if authenticated != nil {
			grantable = authenticated.GetGrantedScopes()
			grantableAudience = authenticated.GetGrantedAudience()
			grantableResource = authenticated.GetGrantedResource()
		}

		// The registration scope is never carried forward onto the rotated management token, even if the token
		// authenticating this update somehow held it: see ExcludeRegistrationScope.
		// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. The scope which permits registration
		// is never carried to the new token.
		grantable = ExcludeRegistrationScope(ctx, h.Config, grantable)

		token, err = NewClientManagementToken(ctx, h.Strategy, h.Store, h.Config, patched, grantable, grantableAudience, grantableResource)
	}

	if err != nil {
		// The replacement client metadata is already persisted, but no replacement token was minted. The client's
		// existing management token (not yet deleted, see below) still works, so nothing is lost.
		return err
	}

	// The old session is deleted only once nothing can prevent the replacement token being returned, as the client has
	// no other means of obtaining one. A failed delete does not fail the request, as the client receives the new token.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7592#section-5
	if oldSignature := requester.GetSignature(); oldSignature != "" {
		// ASVS v5.0.0-7.4.1: A terminated session can not be used again. The previous registration access token is
		// deleted once it is replaced.
		_ = h.Store.DeleteClientRegistrationTokenSession(ctx, oldSignature)
	}

	responder.SetMetadata(responseMetadata)
	responder.SetClientID(id)

	if secret, ok, serr := patched.GetClientSecretPlainText(); serr == nil && ok {
		responder.SetClientSecret(string(secret))
	}

	responder.SetRegistrationAccessToken(token)
	responder.SetRegistrationClientURI(registrationClientURI)

	setRegistrationTimes(patched, responder)

	responder.SetStatusCode(http.StatusOK)

	return nil
}

// checkClientIDAndSecret validates the 'client_id' and 'client_secret' parameters RFC 7592 Section 2.2 permits in a PUT
// body, which arrive in metadata.Extra. A present 'client_id' must match the target id and a present 'client_secret'
// must match the client's current secret. Both keys are deleted from Extra so neither is persisted.
func (h *ClientConfigurationHandler) checkClientIDAndSecret(ctx context.Context, id string, client oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata == nil || len(metadata.Extra) == 0 {
		return nil
	}

	if raw, ok := metadata.Extra[consts.ClientRegistrationResponseClientID]; ok {
		value, isString := raw.(string)

		// ASVS v5.0.0-8.2.2: Access to specific data is restricted. The 'client_id' of the body must be the client the
		// request is for.
		if !isString || value != id {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHint("The 'client_id' in the request body, if present, must match the client_id in the request path."))
		}

		delete(metadata.Extra, consts.ClientRegistrationResponseClientID)
	}

	if raw, ok := metadata.Extra[consts.ClientRegistrationResponseClientSecret]; ok {
		value, isString := raw.(string)

		secret := client.GetClientSecret()

		if !isString || secret == nil {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHint("The 'client_secret' in the request body does not match the client's current secret."))
		}

		if err = secret.Compare(ctx, []byte(value)); err != nil {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHint("The 'client_secret' in the request body does not match the client's current secret.").WithWrap(err).WithDebugError(err))
		}

		delete(metadata.Extra, consts.ClientRegistrationResponseClientSecret)
	}

	if len(metadata.Extra) == 0 {
		metadata.Extra = nil
	}

	return nil
}

// delete implements the DELETE case: it removes the client and its registration session and responds 204 with an empty
// body. Deleting the session is best-effort, as the client is already gone.
func (h *ClientConfigurationHandler) delete(ctx context.Context, id string, requester oauth2.ClientConfigurationRequester, responder oauth2.ClientConfigurationResponder) (err error) {
	if err = h.Store.DeleteClient(ctx, id); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if signature := requester.GetSignature(); signature != "" {
		// ASVS v5.0.0-7.4.1: A terminated session can not be used again. The registration access token is deleted with
		// the client.
		_ = h.Store.DeleteClientRegistrationTokenSession(ctx, signature)
	}

	responder.SetMetadata(nil)
	responder.SetStatusCode(http.StatusNoContent)

	return nil
}

var (
	_ oauth2.RFC7592ClientConfigurationEndpointHandler = (*ClientConfigurationHandler)(nil)
)
