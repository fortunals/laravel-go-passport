package passport

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/web"
)

// Token is a live access token, as a request presented it.
type Token struct {
	ID       string    `json:"id"`
	ClientID uuid.UUID `json:"client_id"`
	// UserID is the user the token acts for, or nil for a client acting for
	// itself.
	UserID *int64   `json:"user_id"`
	Scopes []string `json:"scopes"`
	// Resource is the resource the token is bound to, such as an MCP server's
	// URL.
	Resource  *string   `json:"resource"`
	ExpiresAt time.Time `json:"expires_at"`
	// Transient is set for the API cookie of the application's own
	// JavaScript, which has every scope and no record.
	Transient bool `json:"transient"`

	config *Config
}

// Can reports whether the token grants scope, directly, through a scope that
// includes it, or through [AllScopes].
func (t *Token) Can(scope string) bool {
	return slices.Contains(t.Scopes, AllScopes) || slices.Contains(t.config.Expand(t.Scopes), scope)
}

// TokenOf returns the access token in r's Authorization: Bearer header, or
// the API cookie, if this server signed it, it's current and not revoked, it's
// for the resource r asks for, its client is still active, and the user it
// acts for, if any, can still be found and may still connect the client.
// Otherwise it returns nil.
func TokenOf(r *web.Request) (*Token, error) {
	token, client, err := unverifiedToken(r)
	if token == nil || token.UserID == nil || err != nil {
		return token, err
	}
	allowed, err := From(r).allows(r, *token.UserID, client)
	if !allowed || err != nil {
		return nil, err
	}

	return token, nil
}

// unverifiedToken is TokenOf without checking the token's user, for callers
// that find the user themselves.
func unverifiedToken(r *web.Request) (*Token, *Client, error) {
	bearer := r.BearerToken()
	if bearer == "" {
		token, err := cookieToken(r)

		return token, nil, err
	}
	server := From(r)
	keys, err := server.Keys()
	if err != nil {
		return nil, nil, err
	}
	now := date.Now(r)
	claims, ok := keys.Verify(bearer, now.Unix())
	if !ok {
		return nil, nil, nil
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, nil, nil
	}
	record, err := find[AccessToken](r, jti)
	if record == nil || err != nil {
		return nil, nil, err
	}
	audience, _ := claims["aud"].(string)
	expected := record.ClientID.String()
	if record.Resource != nil {
		expected = *record.Resource
	}
	if record.Revoked || !record.ExpiresAt.After(now) || audience != expected {
		return nil, nil, nil
	}
	// A token bound to a resource, such as one MCP server, works only there.
	if record.Resource != nil && *record.Resource != server.resourceOf(r) {
		return nil, nil, nil
	}
	client, err := FindClient(r, record.ClientID.String())
	if client == nil || err != nil {
		return nil, nil, err
	}

	return &Token{
		ID:        record.ID,
		ClientID:  record.ClientID,
		UserID:    record.UserID,
		Scopes:    record.Scopes.V,
		Resource:  record.Resource,
		ExpiresAt: record.ExpiresAt,
		config:    &server.config,
	}, client, nil
}

// Guard is the request guard for routes that take access tokens, for
// auth.Via. It returns the user the token acts for. A client credentials
// token acts for no user, so it doesn't pass; check those with [RequireAny]
// or [RequireAll].
func Guard[U auth.Authenticatable](r *web.Request) (*U, error) {
	token, client, err := unverifiedToken(r)
	if token == nil || token.UserID == nil || err != nil {
		return nil, err
	}

	return laravel.ServicesOf[*Passport[U]](r).allowedUser(r, *token.UserID, client)
}

// allowedUser returns the user userID, if they can still be found and, with a
// client, may still connect it.
func (p *Passport[U]) allowedUser(ctx context.Context, userID int64, client *Client) (*U, error) {
	user, err := p.users.Find(ctx, strconv.FormatInt(userID, 10))
	if user == nil || err != nil {
		return nil, err
	}
	if client != nil && !mayConnect(ctx, user, client) {
		return nil, nil
	}

	return user, nil
}

// Authenticate is middleware that lets through requests whose access token
// acts for a user, who r.User then returns:
//
//	route.Middleware(passport.Authenticate[models.User]()).Get("/me", users.Me)
func Authenticate[U auth.Authenticatable]() web.Middleware {
	return auth.Via(Guard[U])
}

func mayConnect[U auth.Authenticatable](ctx context.Context, user *U, client *Client) bool {
	connector, ok := any(user).(Connector)

	return !ok || connector.MayConnect(ctx, client)
}

// Scopes is middleware that requires an access token with scopes. A request
// without a live token gets a 401, and a token without the scopes a 403 that
// names them.
type Scopes struct {
	Scopes []string
	// All requires every scope, rather than at least one.
	All bool
	// ClientOnly requires a token a client holds for itself, from the client
	// credentials grant, rather than one acting for a user.
	ClientOnly bool
}

// RequireAll requires a token with every one of scopes.
func RequireAll(scopes ...string) Scopes {
	return Scopes{Scopes: scopes, All: true}
}

// RequireClient requires a client credentials token, one a client holds for
// itself rather than for a user, with every one of scopes. It's for routes
// that only other services call, as Laravel Passport's
// EnsureClientIsResourceOwner middleware is:
//
//	route.Middleware(passport.RequireClient("orders")).Post("/webhooks/orders", orders.Sync)
func RequireClient(scopes ...string) Scopes {
	return Scopes{Scopes: scopes, All: true, ClientOnly: true}
}

// RequireAny requires a token with at least one of scopes, or any live token
// when there are none.
func RequireAny(scopes ...string) Scopes {
	return Scopes{Scopes: scopes}
}

func (m Scopes) Handle(r *web.Request, next web.Next) *web.Response {
	token, err := TokenOf(r)
	if err != nil {
		return web.Fail(err)
	}
	if token == nil || (m.ClientOnly && token.UserID != nil) {
		return bearerError(http.StatusUnauthorized, "invalid_token", "")
	}
	allowed := len(m.Scopes) == 0 || slices.ContainsFunc(m.Scopes, token.Can)
	if m.All {
		allowed = !slices.ContainsFunc(m.Scopes, func(scope string) bool { return !token.Can(scope) })
	}
	if !allowed {
		return bearerError(http.StatusForbidden, "insufficient_scope", strings.Join(m.Scopes, " "))
	}

	return next(r)
}

func bearerError(status int, code, scope string) *web.Response {
	challenge := fmt.Sprintf("Bearer error=%q", code)
	if scope != "" {
		challenge += fmt.Sprintf(", scope=%q", scope)
	}

	return web.JSON(map[string]string{"error": code}).
		WithStatus(status).
		WithHeader("WWW-Authenticate", challenge)
}
