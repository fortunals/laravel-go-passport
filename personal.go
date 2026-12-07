package passport

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// GrantPersonalAccess marks the client that personal access tokens belong to.
// It works at no endpoint: only [CreateToken] issues its tokens.
const GrantPersonalAccess = "personal_access"

// AllScopes is the scope that grants every other. Only personal access tokens
// may hold it.
const AllScopes = "*"

// ErrNoPersonalAccessClient is returned by [CreateToken] before a personal
// access client exists. passport:install and passport:client --personal
// create one.
var ErrNoPersonalAccessClient = errors.New("passport: there's no personal access client: run `laravel passport:client --personal`")

// NewToken is a personal access token just made. PlainText is the token
// itself, to show its user once: only its record is kept.
type NewToken struct {
	PlainText string      `json:"plain_text"`
	Token     AccessToken `json:"token"`
}

// CreateToken makes a personal access token for userID, such as one a user
// creates on a settings page to call the API from a script. It lasts
// PersonalAccessTokenLifetime and has no refresh token. Each scope must be a
// registered one, or [AllScopes]; without any, it gets the DefaultScopes.
//
//	token, err := passport.CreateToken(r, user.ID, "Deploy script", "orders")
func CreateToken[K UserKey](ctx context.Context, userID K, name string, scopes ...string) (*NewToken, error) {
	server := From(ctx)
	for _, scope := range scopes {
		if _, ok := server.config.Scope(scope); !ok && scope != AllScopes {
			return nil, fmt.Errorf("passport: the scope %q doesn't exist", scope)
		}
	}
	if len(scopes) == 0 {
		scopes = slices.Clone(server.config.DefaultScopes)
	}
	client, err := PersonalAccessClient(ctx)
	if err != nil {
		return nil, err
	}

	key := userKey(userID)
	answer, err := server.issue(ctx, grant{
		client:   client,
		userID:   &key,
		scopes:   scopes,
		name:     &name,
		lifetime: server.config.PersonalAccessTokenLifetime,
	})
	if err != nil {
		return nil, err
	}

	return &NewToken{PlainText: answer.AccessToken, Token: *answer.token}, nil
}

// PersonalAccessClient returns the newest personal access client, or
// [ErrNoPersonalAccessClient].
func PersonalAccessClient(ctx context.Context) (*Client, error) {
	client, err := model.Query[Client]().
		WhereEq("revoked", false).
		WhereJSONContains("grant_types", GrantPersonalAccess).
		Latest("created_at").
		First(ctx)
	if db.IsNotFound(err) {
		return nil, ErrNoPersonalAccessClient
	}
	if err != nil {
		return nil, err
	}

	return &client, nil
}

// Tokens returns userID's live personal access tokens, newest first, for a
// settings page that lists and revokes them.
func Tokens[K UserKey](ctx context.Context, userID K) ([]AccessToken, error) {
	key := userKey(userID)
	if err := From(ctx).config.checkUserID(key); err != nil {
		return nil, err
	}

	return model.Query[AccessToken]().
		WhereEq("user_id", key).
		WhereIn("client_id", personalAccessClients()).
		WhereEq("revoked", false).
		WhereGt("expires_at", date.Now(ctx)).
		Latest("created_at").
		Get(ctx)
}

// RevokeToken revokes userID's personal access token id, reporting whether
// there was a live one to revoke.
func RevokeToken[K UserKey](ctx context.Context, userID K, id string) (bool, error) {
	key := userKey(userID)
	if err := From(ctx).config.checkUserID(key); err != nil {
		return false, err
	}

	revoked, err := revokeTokens(ctx, func() *model.Builder[AccessToken] {
		return model.Query[AccessToken]().
			WhereEq("id", id).
			WhereEq("user_id", key).
			WhereIn("client_id", personalAccessClients())
	})

	return revoked > 0, err
}

func personalAccessClients() *db.Query {
	return model.Query[Client]().WhereJSONContains("grant_types", GrantPersonalAccess).Select("id")
}
