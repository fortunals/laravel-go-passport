package passport

import (
	"slices"
	"strings"
	"time"

	"go.laravel.com/config"
)

// Config is the OAuth server's settings. Register reads them from the
// environment, then hands them to each function given to [New]:
//
//	passport.New[models.User](func(cfg *passport.Config) {
//		cfg.Scopes = append(cfg.Scopes, passport.Scope{ID: "orders", Description: "Read your orders"})
//	})
type Config struct {
	// Issuer is named in discovery metadata and tokens. PASSPORT_ISSUER sets
	// it, and APP_URL is used when it's empty.
	Issuer string
	// PrivateKey is the PEM key that signs access tokens. PASSPORT_PRIVATE_KEY
	// sets it; when empty, storage/oauth-private.key is read.
	PrivateKey string
	// PublicKey is the PEM key that checks them. PASSPORT_PUBLIC_KEY sets it;
	// when empty, it's derived from the private key.
	PublicKey string

	// AccessTokenLifetime is PASSPORT_ACCESS_TOKEN_DAYS, 30 days unless set.
	AccessTokenLifetime time.Duration
	// RefreshTokenLifetime is PASSPORT_REFRESH_TOKEN_DAYS, 60 days unless set.
	RefreshTokenLifetime time.Duration
	// PersonalAccessTokenLifetime is PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS, a
	// year unless set.
	PersonalAccessTokenLifetime time.Duration
	AuthCodeLifetime            time.Duration
	// DeviceCodeLifetime is how long a device's user has to approve it.
	DeviceCodeLifetime time.Duration
	// DevicePollingInterval is how often a device may ask whether it's been
	// approved.
	DevicePollingInterval time.Duration

	// Scopes are those clients may ask for: the MCP scopes unless changed.
	Scopes []Scope
	// DefaultScopes are what a token gets when its request names none.
	DefaultScopes []string

	Registration RegistrationConfig

	// Hooks let another package take part in the grants.
	Hooks Hooks

	// TextUserIDs keeps each user_id of the OAuth tables as text, not as a
	// big integer, for users whose IDs are UUIDs, ULIDs or any other key that
	// isn't an integer. It adds a migration that changes the columns, in
	// which integer IDs already stored keep their value. Passport turns it on
	// itself when the user model's ID field isn't an integer, so set it only
	// for a user type without an ID field.
	TextUserIDs bool

	// Cookie names the API cookie [CreateFreshAPIToken] sets: laravel_token
	// unless changed.
	Cookie string
	// IgnoreCSRFToken accepts the API cookie without the CSRF token. Only
	// set it when the cookie can't come from another site, such as with
	// SameSite=Strict.
	IgnoreCSRFToken bool

	// PurgeAfterDays deletes revoked and expired tokens and codes daily, once
	// they're this old. Zero keeps them.
	PurgeAfterDays int
	// PruneRegisteredClientsAfterDays deletes dynamically registered clients
	// without a live token weekly, once they're this old. Zero keeps them.
	PruneRegisteredClientsAfterDays int
}

// RegistrationConfig is dynamic client registration (RFC 7591).
type RegistrationConfig struct {
	// Enabled opens POST /oauth/register. PASSPORT_REGISTRATION sets it.
	Enabled bool
	// RedirectDomains are the origins a registered client's http and https
	// redirect URIs must be on, such as https://claude.ai. "*" allows any, so
	// anyone can register a client that redirects anywhere: then
	// authorization errors for registered clients show a page instead of
	// redirecting, so the server can't be used as an open redirect.
	// PASSPORT_REDIRECT_DOMAINS sets them.
	RedirectDomains []string
	// CustomSchemes are the URI schemes native clients may redirect to, such
	// as cursor. PASSPORT_CUSTOM_SCHEMES sets them.
	CustomSchemes []string
}

// Scope is a permission a client asks the user for.
type Scope struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Implies     []string `json:"implies,omitempty"`
}

// MCPScopes are mcp:read and mcp:write, and mcp:use, which laravel/mcp grants
// and which includes both.
func MCPScopes() []Scope {
	return []Scope{
		{ID: "mcp:use", Description: "Use MCP tools: read and change your data", Implies: []string{"mcp:read", "mcp:write"}},
		{ID: "mcp:read", Description: "Read your data through MCP"},
		{ID: "mcp:write", Description: "Create and change your data through MCP"},
	}
}

func configFromEnv(env *config.Env) Config {
	domains := []string{"https://claude.ai", "https://claude.com", "http://localhost", "http://127.0.0.1"}
	if value, ok := env.Lookup("PASSPORT_REDIRECT_DOMAINS"); ok {
		domains = list(value)
	}

	return Config{
		Issuer:                          env.String("PASSPORT_ISSUER", ""),
		PrivateKey:                      keyFromEnv(env.String("PASSPORT_PRIVATE_KEY", "")),
		PublicKey:                       keyFromEnv(env.String("PASSPORT_PUBLIC_KEY", "")),
		AccessTokenLifetime:             days(env.Int("PASSPORT_ACCESS_TOKEN_DAYS", 30)),
		RefreshTokenLifetime:            days(env.Int("PASSPORT_REFRESH_TOKEN_DAYS", 60)),
		PersonalAccessTokenLifetime:     days(env.Int("PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS", 365)),
		AuthCodeLifetime:                10 * time.Minute,
		DeviceCodeLifetime:              10 * time.Minute,
		DevicePollingInterval:           5 * time.Second,
		Scopes:                          MCPScopes(),
		Cookie:                          "laravel_token",
		PurgeAfterDays:                  7,
		PruneRegisteredClientsAfterDays: 7,
		Registration: RegistrationConfig{
			Enabled:         env.Bool("PASSPORT_REGISTRATION", true),
			RedirectDomains: domains,
			CustomSchemes:   list(env.String("PASSPORT_CUSTOM_SCHEMES", "")),
		},
	}
}

// Scope returns the scope registered as id.
func (c *Config) Scope(id string) (Scope, bool) {
	i := slices.IndexFunc(c.Scopes, func(scope Scope) bool { return scope.ID == id })
	if i < 0 {
		return Scope{}, false
	}

	return c.Scopes[i], true
}

// Expand returns granted with every scope they include, so mcp:use brings
// mcp:read and mcp:write.
func (c *Config) Expand(granted []string) []string {
	var scopes []string
	pending := slices.Clone(granted)
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if slices.Contains(scopes, id) {
			continue
		}
		if scope, ok := c.Scope(id); ok {
			pending = append(pending, scope.Implies...)
		}
		scopes = append(scopes, id)
	}

	return scopes
}

// Env files can't hold line breaks, so keys arrive with \n written out.
func keyFromEnv(value string) string {
	return strings.ReplaceAll(value, `\n`, "\n")
}

func days(n int) time.Duration {
	return time.Duration(max(n, 0)) * 24 * time.Hour
}

func list(value string) []string {
	var items []string
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' }) {
		if item = strings.TrimSuffix(strings.TrimSpace(item), "/"); item != "" {
			items = append(items, item)
		}
	}

	return items
}
