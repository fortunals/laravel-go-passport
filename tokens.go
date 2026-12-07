package passport

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// issued is the token endpoint's successful answer.
type issued struct {
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`

	token *AccessToken
	// codeID is the code the grant exchanged, if any.
	codeID string
	// extra holds members Hooks.Issuing adds.
	extra map[string]any
}

// body is the answer to send: the issued tokens, with any members a hook
// added, which can't replace the tokens'.
func (a *issued) body() any {
	if len(a.extra) == 0 {
		return a
	}
	body := map[string]any{}
	for name, value := range a.extra {
		body[name] = value
	}
	body["token_type"] = a.TokenType
	body["expires_in"] = a.ExpiresIn
	body["access_token"] = a.AccessToken
	body["scope"] = a.Scope
	if a.RefreshToken != "" {
		body["refresh_token"] = a.RefreshToken
	}

	return body
}

// secret returns a random secret for a code or token: 64 letters and digits,
// about 380 bits.
func secret() string {
	return str.Random(64)
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))

	return hex.EncodeToString(sum[:])
}

// validResource returns a resource indicator (RFC 8707) a client may ask a
// token for, without its trailing slash: an absolute URL on this application
// without a fragment, such as an MCP server's. Tokens are never issued for
// another site's resources, which could trust this server's keys too.
func (s *Server) validResource(resource string) (string, bool) {
	parsed, err := url.Parse(resource)
	if err != nil || parsed.Fragment != "" || strings.Contains(resource, "#") || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", false
	}
	resource = strings.TrimRight(resource, "/")
	if resource != s.appURL && !strings.HasPrefix(resource, s.appURL+"/") {
		return "", false
	}

	return resource, true
}

// resourceOf returns the resource a request is for: the application's URL and
// the request's path, the way protected resource metadata names it.
func (s *Server) resourceOf(r *web.Request) string {
	return s.appURL + strings.TrimRight(r.URL.Path, "/")
}

// grant is what a new access token is for.
type grant struct {
	client *Client
	// userID is the user the token acts for, or nil for the client itself.
	userID   *string
	scopes   []string
	resource *string
	// refresh adds a refresh token.
	refresh bool
	// name names a personal access token.
	name *string
	// lifetime is how long the token lasts: AccessTokenLifetime when zero.
	lifetime time.Duration
}

// issue makes an access token for g, with a refresh token when g asks.
func (s *Server) issue(ctx context.Context, g grant) (*issued, error) {
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	if g.userID != nil {
		if err := s.config.checkUserID(*g.userID); err != nil {
			return nil, err
		}
	}
	now := date.Now(ctx)
	expiresAt := now.Add(cmp.Or(g.lifetime, s.config.AccessTokenLifetime))
	token := AccessToken{
		ID:        str.Random(80),
		UserID:    g.userID,
		ClientID:  g.client.ID,
		Name:      g.name,
		Scopes:    db.NewJSON(nonNil(g.scopes)),
		Resource:  g.resource,
		ExpiresAt: expiresAt,
	}
	if err := model.Create(ctx, &token); err != nil {
		return nil, err
	}
	if err := event.Dispatch(ctx, AccessTokenCreated{TokenID: token.ID, UserID: token.UserID, ClientID: token.ClientID}); err != nil {
		return nil, err
	}

	audience := g.client.ID.String()
	if g.resource != nil {
		audience = *g.resource
	}
	claims := map[string]any{
		"iss":       s.issuer,
		"aud":       audience,
		"client_id": g.client.ID.String(),
		"jti":       token.ID,
		"iat":       now.Unix(),
		"nbf":       now.Unix(),
		"exp":       expiresAt.Unix(),
		"scopes":    token.Scopes.V,
	}
	if g.userID != nil {
		claims["sub"] = *g.userID
	}
	signed, err := keys.Sign(claims)
	if err != nil {
		return nil, err
	}

	answer := &issued{
		TokenType:   "Bearer",
		ExpiresIn:   expiresAt.Unix() - now.Unix(),
		AccessToken: signed,
		Scope:       strings.Join(g.scopes, " "),
		token:       &token,
	}
	if g.refresh {
		answer.RefreshToken = secret()
		record := RefreshToken{
			ID:            sha256Hex(answer.RefreshToken),
			AccessTokenID: token.ID,
			ExpiresAt:     now.Add(s.config.RefreshTokenLifetime),
		}
		if err := model.Create(ctx, &record); err != nil {
			return nil, err
		}
		if err := event.Dispatch(ctx, RefreshTokenCreated{RefreshTokenID: record.ID, AccessTokenID: token.ID}); err != nil {
			return nil, err
		}
	}

	return answer, nil
}

// revokeAccessToken revokes an access token and the refresh tokens that could
// replace it.
func revokeAccessToken(ctx context.Context, id string) error {
	_, err := revokeTokens(ctx, func() *model.Builder[AccessToken] {
		return model.Query[AccessToken]().WhereEq("id", id)
	})

	return err
}

// revokeGrant revokes every token userID granted client, so the client loses
// access at once.
func revokeGrant(ctx context.Context, userID string, clientID any) error {
	_, err := revokeTokens(ctx, func() *model.Builder[AccessToken] {
		return model.Query[AccessToken]().WhereEq("user_id", userID).WhereEq("client_id", clientID)
	})

	return err
}

func nonNil(scopes []string) []string {
	if scopes == nil {
		return []string{}
	}

	return scopes
}

func daysAgo(ctx context.Context, days int) time.Time {
	return date.Now(ctx).Add(-time.Duration(max(days, 0)) * 24 * time.Hour)
}

// IssueToken issues an access token for client, acting for userID, or for the
// client itself when userID is nil, with scopes, each a registered one. It
// skips every grant's checks: it's for tests, such as package passporttest's,
// and for trusted code that has already decided the token is due. It never
// grants [AllScopes], which only [CreateToken] may.
func IssueToken(ctx context.Context, client *Client, userID *string, scopes ...string) (string, error) {
	for _, scope := range scopes {
		if _, ok := From(ctx).config.Scope(scope); !ok {
			return "", fmt.Errorf("passport: the scope %q doesn't exist", scope)
		}
	}
	answer, err := From(ctx).issue(ctx, grant{client: client, userID: userID, scopes: scopes})
	if err != nil {
		return "", err
	}

	return answer.AccessToken, nil
}
