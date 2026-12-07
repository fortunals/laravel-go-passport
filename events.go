package passport

import (
	"context"
	"errors"
	"uuid"

	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
)

// AccessTokenCreated is dispatched when Passport issues an access token, by
// any grant or by [CreateToken]. Listen for it with event.Listen.
type AccessTokenCreated struct {
	TokenID string `json:"token_id"`
	// UserID is the user the token acts for, or nil for a client acting for
	// itself.
	UserID   *string   `json:"user_id"`
	ClientID uuid.UUID `json:"client_id"`
}

// RefreshTokenCreated is dispatched when Passport issues a refresh token.
type RefreshTokenCreated struct {
	// RefreshTokenID is the refresh token record's ID, the hash of the token.
	RefreshTokenID string `json:"refresh_token_id"`
	AccessTokenID  string `json:"access_token_id"`
}

// AccessTokenRevoked is dispatched for each live access token Passport
// revokes: through POST /oauth/revoke, a refresh, a disconnection,
// [RevokeToken], or a reused code or refresh token ending a grant.
type AccessTokenRevoked struct {
	TokenID  string    `json:"token_id"`
	UserID   *string   `json:"user_id"`
	ClientID uuid.UUID `json:"client_id"`
}

// revokeTokens revokes the access tokens where selects, and the refresh tokens
// that could replace them, dispatching AccessTokenRevoked for each that was
// live. It returns how many were.
func revokeTokens(ctx context.Context, where func() *model.Builder[AccessToken]) (int, error) {
	live, err := where().WhereEq("revoked", false).Get(ctx)
	if err != nil {
		return 0, err
	}
	if _, err := model.Query[RefreshToken]().WhereIn("access_token_id", where().Select("id")).Update(ctx, db.Values{"revoked": true}); err != nil {
		return 0, err
	}
	if len(live) == 0 {
		return 0, nil
	}
	if _, err := model.Query[AccessToken]().WhereIn("id", model.Keys(live)).Update(ctx, db.Values{"revoked": true}); err != nil {
		return 0, err
	}

	var errs []error
	for _, token := range live {
		errs = append(errs, event.Dispatch(ctx, AccessTokenRevoked{TokenID: token.ID, UserID: token.UserID, ClientID: token.ClientID}))
	}

	return len(live), errors.Join(errs...)
}
