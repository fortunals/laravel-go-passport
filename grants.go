package passport

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/rate"
	"go.laravel.com/web"
)

// oauthError is an OAuth error response (RFC 6749 section 5.2).
type oauthError struct {
	status      int
	code        string
	description string
	// basic asks the client for HTTP Basic credentials, when it sent them.
	basic bool
}

func badRequest(code, description string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, code: code, description: description}
}

func invalidGrant(description string) *oauthError {
	return badRequest("invalid_grant", description)
}

func invalidClient(basic bool) *oauthError {
	return &oauthError{status: http.StatusUnauthorized, code: "invalid_client", description: "Client authentication failed.", basic: basic}
}

func unauthorizedClient() *oauthError {
	return badRequest("unauthorized_client", "The client may not use this grant type.")
}

func (e *oauthError) response() *web.Response {
	res := noStore(web.JSON(map[string]string{"error": e.code, "error_description": e.description}).WithStatus(e.status))
	if e.basic {
		res.WithHeader("WWW-Authenticate", `Basic realm="oauth"`)
	}

	return res
}

func noStore(res *web.Response) *web.Response {
	return res.WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
}

type tokenRequest struct {
	GrantType    string `json:"grant_type"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
	DeviceCode   string `json:"device_code"`
	// Scope is a pointer, since an empty scope on a refresh keeps the scopes.
	Scope    *string `json:"scope"`
	Resource string  `json:"resource"`
}

// issueToken answers POST /oauth/token.
func issueToken(r *web.Request) *web.Response {
	input, _ := r.Bind[tokenRequest]()
	client, failure, err := authenticateClient(r, input.ClientID, input.ClientSecret)
	if err != nil {
		return web.Fail(err)
	}
	if failure != nil {
		return failure.response()
	}

	var answer *issued
	switch input.GrantType {
	case "authorization_code":
		answer, failure, err = exchangeCode(r, client, input)
	case "refresh_token":
		answer, failure, err = refresh(r, client, input)
	case "client_credentials":
		answer, failure, err = clientCredentials(r, client, input)
	case GrantDeviceCode:
		answer, failure, err = exchangeDeviceCode(r, client, input)
	case "":
		failure = badRequest("invalid_request", "The request names no grant type.")
	default:
		failure = badRequest("unsupported_grant_type", "The grant type isn't supported.")
	}
	if err != nil {
		return web.Fail(err)
	}
	if failure != nil {
		return failure.response()
	}
	if hook := From(r).config.Hooks.Issuing; hook != nil {
		issuance := &Issuance{
			GrantType:   input.GrantType,
			Client:      client,
			UserID:      answer.token.UserID,
			Scopes:      answer.token.Scopes.V,
			AccessToken: answer.AccessToken,
			Token:       answer.token,
			CodeID:      answer.codeID,
			Response:    map[string]any{},
		}
		if err := hook(r, issuance); err != nil {
			return web.Fail(err)
		}
		answer.extra = issuance.Response
	}

	return noStore(web.JSON(answer.body()))
}

func exchangeCode(ctx context.Context, client *Client, input tokenRequest) (*issued, *oauthError, error) {
	if !client.HasGrantType("authorization_code") {
		return nil, unauthorizedClient(), nil
	}
	if input.Code == "" {
		return nil, badRequest("invalid_request", "The request has no code."), nil
	}
	code, err := find[AuthCode](ctx, sha256Hex(input.Code))
	if err != nil {
		return nil, nil, err
	}
	if code == nil || code.ClientID != client.ID {
		return nil, invalidGrant("The authorization code is invalid."), nil
	}
	if !code.ExpiresAt.After(date.Now(ctx)) {
		return nil, invalidGrant("The authorization code has expired."), nil
	}
	if code.RedirectURI != nil && input.RedirectURI != *code.RedirectURI {
		return nil, invalidGrant("The redirect URI doesn't match the authorization request."), nil
	}
	// A verifier for a code without a challenge means the code isn't the one
	// the client asked for, as in a code injection (RFC 9700 section 2.1.1).
	if code.CodeChallenge == nil && input.CodeVerifier != "" {
		return nil, invalidGrant("The authorization request had no PKCE code challenge."), nil
	}
	if code.CodeChallenge != nil {
		if input.CodeVerifier == "" {
			return nil, badRequest("invalid_request", "The request has no PKCE code verifier."), nil
		}
		if !pkceMatches(*code.CodeChallenge, input.CodeVerifier) {
			return nil, invalidGrant("The PKCE code verifier doesn't match the challenge."), nil
		}
	}

	// Spending the code and checking that it was unspent is one statement, so
	// two requests racing with one code can't both win.
	spent, err := model.Query[AuthCode]().WhereEq("id", code.ID).WhereEq("revoked", false).Update(ctx, db.Values{"revoked": true})
	if err != nil {
		return nil, nil, err
	}
	if spent == 0 {
		// A code used twice may have been stolen, so the tokens it bought go
		// too (RFC 6749 section 4.1.2).
		if err := revokeGrant(ctx, code.UserID, client.ID); err != nil {
			return nil, nil, err
		}

		return nil, invalidGrant("The authorization code has already been used."), nil
	}

	resource, failure := From(ctx).boundResource(code.Resource, input.Resource)
	if failure != nil {
		return nil, failure, nil
	}
	answer, err := From(ctx).issue(ctx, grant{client: client, userID: &code.UserID, scopes: code.Scopes.V, resource: resource, refresh: client.HasGrantType("refresh_token")})
	if answer != nil {
		answer.codeID = code.ID
	}

	return answer, nil, err
}

func refresh(ctx context.Context, client *Client, input tokenRequest) (*issued, *oauthError, error) {
	if !client.HasGrantType("refresh_token") {
		return nil, unauthorizedClient(), nil
	}
	if input.RefreshToken == "" {
		return nil, badRequest("invalid_request", "The request has no refresh token."), nil
	}
	record, err := find[RefreshToken](ctx, sha256Hex(input.RefreshToken))
	if record == nil || err != nil {
		return nil, invalidGrant("The refresh token is invalid."), err
	}
	access, err := find[AccessToken](ctx, record.AccessTokenID)
	if access == nil || err != nil || access.ClientID != client.ID {
		return nil, invalidGrant("The refresh token is invalid."), err
	}
	if !record.ExpiresAt.After(date.Now(ctx)) {
		return nil, invalidGrant("The refresh token has expired."), nil
	}

	server := From(ctx)
	scopes := access.Scopes.V
	if input.Scope != nil {
		requested := strings.Fields(*input.Scope)
		allowed := server.config.Expand(access.Scopes.V)
		if slices.ContainsFunc(requested, func(scope string) bool { return !slices.Contains(allowed, scope) }) {
			return nil, badRequest("invalid_scope", "A refresh can't add scopes."), nil
		}
		if len(requested) > 0 {
			scopes = requested
		}
	}
	resource, failure := server.boundResource(access.Resource, input.Resource)
	if failure != nil {
		return nil, failure, nil
	}

	rotated, err := model.Query[RefreshToken]().WhereEq("id", record.ID).WhereEq("revoked", false).Update(ctx, db.Values{"revoked": true})
	if err != nil {
		return nil, nil, err
	}
	if rotated == 0 {
		// Each refresh token works once. When a spent one comes back, someone
		// has a copy, so the whole grant ends and the user connects again.
		if access.UserID != nil {
			if err := revokeGrant(ctx, *access.UserID, client.ID); err != nil {
				return nil, nil, err
			}
		}

		return nil, invalidGrant("The refresh token has already been used."), nil
	}
	if err := revokeAccessToken(ctx, access.ID); err != nil {
		return nil, nil, err
	}
	answer, err := server.issue(ctx, grant{client: client, userID: access.UserID, scopes: scopes, resource: resource, refresh: true})

	return answer, nil, err
}

func clientCredentials(ctx context.Context, client *Client, input tokenRequest) (*issued, *oauthError, error) {
	if !client.Confidential() || !client.HasGrantType("client_credentials") {
		return nil, unauthorizedClient(), nil
	}
	server := From(ctx)
	scopes, failure := server.requestedScopes(input.Scope)
	if failure != nil {
		return nil, failure, nil
	}
	resource, failure := server.boundResource(nil, input.Resource)
	if failure != nil {
		return nil, failure, nil
	}
	answer, err := server.issue(ctx, grant{client: client, scopes: scopes, resource: resource})

	return answer, nil, err
}

// boundResource returns the resource the new token is for: the one the grant
// is bound to, which a token request may repeat but not change, or else the
// one the request names.
func (s *Server) boundResource(granted *string, requested string) (*string, *oauthError) {
	if requested != "" {
		valid, ok := s.validResource(requested)
		if !ok {
			return nil, badRequest("invalid_target", "The resource isn't a URL on this application.")
		}
		if granted != nil && *granted != valid {
			return nil, badRequest("invalid_target", "The resource isn't the one the grant is for.")
		}
		requested = valid
	}
	if granted != nil {
		return granted, nil
	}
	if requested == "" {
		return nil, nil
	}

	return &requested, nil
}

// pkceMatches checks a verifier against its S256 challenge (RFC 7636).
func pkceMatches(challenge, verifier string) bool {
	valid := len(verifier) >= 43 && len(verifier) <= 128 && !strings.ContainsFunc(verifier, func(c rune) bool {
		return !isAlphanumeric(c) && !strings.ContainsRune("-._~", c)
	})
	sum := sha256.Sum256([]byte(verifier))
	digest := b64.EncodeToString(sum[:])

	return valid && subtle.ConstantTimeCompare([]byte(digest), []byte(challenge)) == 1
}

func isAlphanumeric(c rune) bool {
	return c < 128 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')
}

// authenticateClient returns the client the request authenticates as: by HTTP
// Basic, by client_secret in the body, or, for a public client, by client_id
// alone.
func authenticateClient(r *web.Request, id, secret string) (*Client, *oauthError, error) {
	basicID, basicSecret, basic := basicCredentials(r)
	if basic {
		id, secret = basicID, basicSecret
	}
	if id == "" {
		return nil, invalidClient(basic), nil
	}
	client, err := FindClient(r, id)
	if client == nil || err != nil {
		return nil, invalidClient(basic), err
	}
	if client.Secret == nil {
		return client, nil, nil
	}

	// Each check is a bcrypt hash, so failed ones are limited for each client
	// and address, rather than for the address alone, which hosted clients
	// share.
	key := "passport.client-auth:" + client.ID.String() + ":" + r.IP()
	var full *rate.TooManyAttemptsError
	quota, err := rate.Check(r, key, failedClientAuthLimit)
	if err != nil && !errors.As(err, &full) {
		return nil, nil, err
	}
	if full != nil || quota.Remaining <= 0 {
		return nil, &oauthError{status: http.StatusTooManyRequests, code: "invalid_client", description: "Too many failed attempts. Try again in a minute.", basic: basic}, nil
	}
	if secret == "" || !hash.Check(secret, *client.Secret) {
		// Reaching the limit is the next request's answer, not this one's.
		if err := rate.Hit(r, key, failedClientAuthLimit); err != nil && !errors.As(err, &full) {
			return nil, nil, err
		}

		return nil, invalidClient(basic), nil
	}

	return client, nil, nil
}

// failedClientAuthLimit is how many wrong secrets a client may get from one
// address.
var failedClientAuthLimit = rate.PerMinute(10)

// basicCredentials reads HTTP Basic credentials, which are form-encoded first
// (RFC 6749 section 2.3.1).
func basicCredentials(r *web.Request) (id, secret string, ok bool) {
	encoded, found := strings.CutPrefix(r.Header.Get("Authorization"), "Basic ")
	if !found {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	rawID, rawSecret, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", "", false
	}
	id, idErr := url.QueryUnescape(rawID)
	secret, secretErr := url.QueryUnescape(rawSecret)

	return id, secret, idErr == nil && secretErr == nil
}

type revokeRequest struct {
	Token        string `json:"token"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// revokeToken answers POST /oauth/revoke (RFC 7009): a client gives back an
// access or refresh token it holds. Unknown tokens succeed too, as the RFC
// asks.
func revokeToken(r *web.Request) *web.Response {
	input, _ := r.Bind[revokeRequest]()
	client, failure, err := authenticateClient(r, input.ClientID, input.ClientSecret)
	if err != nil {
		return web.Fail(err)
	}
	if failure != nil {
		return failure.response()
	}
	if input.Token == "" {
		return badRequest("invalid_request", "The request has no token.").response()
	}

	accessID, err := accessTokenIDOf(r, input.Token)
	if err != nil {
		return web.Fail(err)
	}
	access, err := find[AccessToken](r, accessID)
	if err != nil {
		return web.Fail(err)
	}
	if access != nil && access.ClientID == client.ID {
		if err := revokeAccessToken(r, access.ID); err != nil {
			return web.Fail(err)
		}
	}

	return noStore(web.JSON(map[string]any{}))
}

// accessTokenIDOf returns the access token that token is, or that it can
// replace when it's a refresh token.
func accessTokenIDOf(r *web.Request, token string) (string, error) {
	keys, err := From(r).Keys()
	if err != nil {
		return "", err
	}
	if claims, ok := keys.Verify(token, date.Now(r).Unix()); ok {
		jti, _ := claims["jti"].(string)

		return jti, nil
	}
	refresh, err := find[RefreshToken](r, sha256Hex(token))
	if refresh == nil || err != nil {
		return "", err
	}

	return refresh.AccessTokenID, nil
}
