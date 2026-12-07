package passport

import (
	"context"
	"net/url"
	"slices"
	"time"
	"uuid"

	"go.laravel.com/db"
	"go.laravel.com/model"
)

// Client is an application that may ask users for access, or get tokens for
// itself.
type Client struct {
	ID uuid.UUID `json:"id"`
	// UserID is the user who owns the client, if a user created it.
	UserID *string `json:"user_id"`
	Name   string  `json:"name"`
	// Secret is the secret's bcrypt hash. Public clients, such as native apps
	// and MCP connectors, have none.
	Secret       *string           `json:"-"`
	RedirectURIs db.JSON[[]string] `json:"redirect_uris" db:"redirect_uris"`
	GrantTypes   db.JSON[[]string] `json:"grant_types" db:"grant_types"`
	// SkipsConsent approves users without a consent screen, for the
	// application's own clients. A registered client always shows consent.
	SkipsConsent bool `json:"skips_consent" db:"skips_consent"`
	// Registered is set for clients that registered themselves through
	// POST /oauth/register.
	Registered bool      `json:"registered"`
	LogoURI    *string   `json:"logo_uri" db:"logo_uri"`
	ClientURI  *string   `json:"client_uri" db:"client_uri"`
	Revoked    bool      `json:"revoked"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (Client) TableName() string { return "oauth_clients" }

// FindClient returns the client with id that hasn't been revoked, or nil.
func FindClient(ctx context.Context, id string) (*Client, error) {
	key, err := uuid.Parse(id)
	if err != nil {
		return nil, nil
	}
	client, err := model.Query[Client]().WhereEq("revoked", false).Find(ctx, key)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &client, nil
}

// Confidential reports whether the client keeps a secret, and so must
// authenticate at the token endpoint.
func (c *Client) Confidential() bool {
	return c.Secret != nil
}

func (c *Client) HasGrantType(grant string) bool {
	return slices.Contains(c.GrantTypes.V, grant)
}

// SkipsAuthorization reports whether users go straight through without a
// consent screen.
func (c *Client) SkipsAuthorization() bool {
	return c.SkipsConsent && !c.Registered && c.Identifiable()
}

// Identifiable reports whether only the client itself can receive its codes:
// it keeps a secret, or each of its redirect URIs is https on a real host. A
// public client redirecting to a loopback address or a custom scheme could be
// any app on the user's machine, so it always shows consent (RFC 8252 section
// 8.6).
func (c *Client) Identifiable() bool {
	if c.Confidential() {
		return true
	}

	return !slices.ContainsFunc(c.RedirectURIs.V, func(uri string) bool {
		parsed, err := url.Parse(uri)

		if err != nil || parsed.Scheme != "https" {
			return true
		}
		switch parsed.Hostname() {
		case "", "localhost", "127.0.0.1", "::1":
			return true
		}

		return false
	})
}

// AuthCode is a single-use code a user's approval gives the client, to
// exchange for tokens.
type AuthCode struct {
	// ID is the SHA-256 hash of the code the client holds.
	ID       string            `json:"id"`
	UserID   string            `json:"user_id"`
	ClientID uuid.UUID         `json:"client_id"`
	Scopes   db.JSON[[]string] `json:"scopes"`
	// RedirectURI is the one the authorization request named, which the token
	// request must repeat.
	RedirectURI         *string `json:"redirect_uri" db:"redirect_uri"`
	CodeChallenge       *string `json:"code_challenge" db:"code_challenge"`
	CodeChallengeMethod *string `json:"code_challenge_method" db:"code_challenge_method"`
	// Resource is what the tokens are for, such as an MCP server's URL, which
	// becomes their audience.
	Resource  *string   `json:"resource"`
	Revoked   bool      `json:"revoked"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (AuthCode) TableName() string { return "oauth_auth_codes" }

// AccessToken is an access token's record. The token itself is a JWT whose jti
// is this record's ID.
type AccessToken struct {
	ID string `json:"id"`
	// UserID is the user the token acts for, or nil for a client credentials
	// token.
	UserID   *string           `json:"user_id"`
	ClientID uuid.UUID         `json:"client_id"`
	Name     *string           `json:"name"`
	Scopes   db.JSON[[]string] `json:"scopes"`
	// Resource is the token's JWT aud. Without one, the audience is the client.
	Resource  *string   `json:"resource"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (AccessToken) TableName() string { return "oauth_access_tokens" }

// RefreshToken is a refresh token's record, for the access token it can
// replace.
type RefreshToken struct {
	// ID is the SHA-256 hash of the token the client holds.
	ID            string    `json:"id"`
	AccessTokenID string    `json:"access_token_id"`
	Revoked       bool      `json:"revoked"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func (RefreshToken) TableName() string { return "oauth_refresh_tokens" }

// find returns the model with key, or nil when there's none.
func find[T any](ctx context.Context, key any) (*T, error) {
	found, err := model.Find[T](ctx, key)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &found, nil
}
