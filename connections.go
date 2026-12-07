package passport

import (
	"context"
	"net/http"
	"slices"
	"time"
	"uuid"

	"go.laravel.com/date"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// Connection is an application a user granted access, with a token or refresh
// token still live.
type Connection struct {
	ClientID    uuid.UUID `json:"client_id"`
	Name        string    `json:"name"`
	LogoURI     *string   `json:"logo_uri"`
	ClientURI   *string   `json:"client_uri"`
	Scopes      []string  `json:"scopes"`
	ConnectedAt time.Time `json:"connected_at"`
}

// Connections returns the applications userID has connected, most recent
// first, for a settings page that lets them disconnect one.
func Connections[K UserKey](ctx context.Context, userID K) ([]Connection, error) {
	key := userKey(userID)
	if err := From(ctx).config.checkUserID(key); err != nil {
		return nil, err
	}

	tokens, err := model.Query[AccessToken]().WhereEq("user_id", key).WhereEq("revoked", false).Get(ctx)
	if err != nil {
		return nil, err
	}
	refreshable, err := model.Query[RefreshToken]().
		WhereIn("access_token_id", model.Keys(tokens)).
		WhereEq("revoked", false).
		WhereGt("expires_at", date.Now(ctx)).
		Pluck[string](ctx, "access_token_id")
	if err != nil {
		return nil, err
	}

	now := date.Now(ctx)
	byClient := map[uuid.UUID]*Connection{}
	for _, token := range tokens {
		if !token.ExpiresAt.After(now) && !slices.Contains(refreshable, token.ID) {
			continue
		}
		connection, ok := byClient[token.ClientID]
		if !ok {
			connection = &Connection{ClientID: token.ClientID, Scopes: []string{}, ConnectedAt: token.CreatedAt}
			byClient[token.ClientID] = connection
		}
		for _, scope := range token.Scopes.V {
			if !slices.Contains(connection.Scopes, scope) {
				connection.Scopes = append(connection.Scopes, scope)
			}
		}
		if token.CreatedAt.Before(connection.ConnectedAt) {
			connection.ConnectedAt = token.CreatedAt
		}
	}

	connections := []Connection{}
	for id, connection := range byClient {
		client, err := find[Client](ctx, id)
		if err != nil {
			return nil, err
		}
		// Personal access tokens are the user's own, listed by Tokens.
		if client == nil || client.HasGrantType(GrantPersonalAccess) {
			continue
		}
		connection.Name, connection.LogoURI, connection.ClientURI = client.Name, client.LogoURI, client.ClientURI
		connections = append(connections, *connection)
	}
	slices.SortFunc(connections, func(a, b Connection) int { return b.ConnectedAt.Compare(a.ConnectedAt) })

	return connections, nil
}

// Disconnect ends every token userID granted clientID, at once.
func Disconnect[K UserKey](ctx context.Context, userID K, clientID uuid.UUID) error {
	key := userKey(userID)
	if err := From(ctx).config.checkUserID(key); err != nil {
		return err
	}

	return revokeGrant(ctx, key, clientID)
}

// connections answers GET /oauth/connections.
func (p *Passport[U]) connections(r *web.Request) *web.Response {
	userID, err := currentUserID(r)
	if err != nil {
		return web.Fail(err)
	}
	connections, err := Connections(r, userID)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(connections)
}

// disconnect answers DELETE /oauth/connections/{client}.
func (p *Passport[U]) disconnect(r *web.Request) *web.Response {
	clientID, err := uuid.Parse(r.PathValue("client"))
	if err != nil {
		return web.Abort(http.StatusNotFound)
	}
	userID, err := currentUserID(r)
	if err != nil {
		return web.Fail(err)
	}
	if err := Disconnect(r, userID, clientID); err != nil {
		return web.Fail(err)
	}

	return web.Back().WithStatus(http.StatusSeeOther)
}
