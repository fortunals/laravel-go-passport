// Package passport is an OAuth 2 authorization server for Laravel for Go,
// after Laravel Passport: authorization codes with PKCE, rotating refresh
// tokens, client credentials, personal access tokens, dynamic client
// registration for MCP clients such as Claude, a consent screen, revocation,
// and discovery.
//
// Install it in bootstrap/app.go for the application's user type, and guard
// API routes with [Authenticate]:
//
//	Packages: []laravel.Package{passport.New[models.User]()},
//
//	route.Middleware(passport.Authenticate[models.User]()).Get("/me", users.Me)
//
// Passport needs auth.Session and inertia.Middleware in the web group, and a
// route named login.
package passport

import (
	"cmp"
	"context"
	"strconv"
	"strings"
	"sync"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"

	"github.com/reusserdesign/laravel-go-passport/migrations"
)

// Passport is the package, for the application's user type U. U is any
// struct that auth.Session logs in: Passport reads its ID through the auth
// package, and asks it [Connector] when it implements that.
type Passport[U auth.Authenticatable] struct {
	configure []func(cfg *Config)
	users     auth.Users[U]
}

// Connector is implemented by a user type that limits which clients its users
// may connect, such as only staff. Passport asks when the consent screen
// opens, when the user approves, and on every request with a token.
type Connector interface {
	MayConnect(ctx context.Context, client *Client) bool
}

// New returns the package. Each configure function changes the settings read
// from the environment.
func New[U auth.Authenticatable](configure ...func(cfg *Config)) *Passport[U] {
	return &Passport[U]{configure: configure, users: auth.ModelUsers[U]{}}
}

// WithUsers finds the users that tokens act for with users, such as the
// application's own auth.Users that leaves out suspended accounts.
func (p *Passport[U]) WithUsers(users auth.Users[U]) *Passport[U] {
	p.users = users

	return p
}

// Configure adds functions that change the settings read from the
// environment, as those given to [New] do. It's for packages that build on
// Passport, such as an OpenID Connect layer, which install it themselves.
func (p *Passport[U]) Configure(configure ...func(cfg *Config)) *Passport[U] {
	p.configure = append(p.configure, configure...)

	return p
}

// Users returns what finds the users that tokens act for: the ones given to
// [Passport.WithUsers], or else auth.ModelUsers.
func (p *Passport[U]) Users() auth.Users[U] {
	return p.users
}

// Server is the OAuth server's state that doesn't depend on the user type:
// its settings and signing keys.
type Server struct {
	config Config
	issuer string
	appURL string
	keys   func() (*Keys, error)
	// allows reports whether the user a token acts for can still be found and
	// may still connect client, for checks that don't know the user type.
	allows func(ctx context.Context, userID string, client *Client) (bool, error)
}

// From returns the Server that ctx's application installed.
func From(ctx context.Context) *Server {
	return laravel.ServicesOf[*Server](ctx)
}

// Config returns the settings.
func (s *Server) Config() *Config {
	return &s.config
}

// Keys returns the signing keys, loading them on first use.
func (s *Server) Keys() (*Keys, error) {
	return s.keys()
}

// Issuer returns PASSPORT_ISSUER, or else APP_URL, without a trailing slash.
func (s *Server) Issuer() string {
	return s.issuer
}

// Register installs the package. Its routes:
//
//	GET    /oauth/authorize                         web, the consent screen
//	POST   /oauth/authorize                         web, signed in: approve
//	POST   /oauth/authorize/deny, DELETE /oauth/authorize   web, signed in: deny
//	GET    /oauth/device, GET /oauth/device/authorize   web, signed in: a device's code
//	POST   /oauth/device/authorize, POST /oauth/device/authorize/deny   web, signed in
//	GET    /oauth/connections, DELETE /oauth/connections/{client}   web, signed in
//	POST   /oauth/device/code                       bare, 30 a minute
//	POST   /oauth/token, POST /oauth/revoke          bare
//	POST   /oauth/register                          bare, 10 a minute
//	GET    /.well-known/oauth-authorization-server[/{path...}], /.well-known/jwks.json
func (p *Passport[U]) Register(app *laravel.Registrar) error {
	cfg := configFromEnv(app.Env())
	for _, change := range p.configure {
		change(&cfg)
	}
	cfg.TextUserIDs = cfg.TextUserIDs || textKey[U]()
	appConfig := app.Config()
	appURL := strings.TrimRight(appConfig.App.URL, "/")
	storage, testing := appConfig.App.StoragePath(), appConfig.App.Env == config.Testing

	server := &Server{
		config: cfg,
		issuer: strings.TrimRight(cmp.Or(cfg.Issuer, appURL), "/"),
		appURL: appURL,
	}
	server.allows = func(ctx context.Context, userID string, client *Client) (bool, error) {
		user, err := p.allowedUser(ctx, userID, client)

		return user != nil, err
	}
	// Loaded on first use, so passport:keys runs before there are keys.
	server.keys = sync.OnceValues(func() (*Keys, error) { return loadKeys(&cfg, storage, testing) })

	app.Services(p)
	app.Services(server)
	app.Migrations(migrations.All...)
	if cfg.TextUserIDs {
		app.Migrations(migrations.TextUserIDs)
	}
	app.Commands(&Install{}, &MakeKeys{}, &MakeClient{}, &Purge{}, &PruneClients{})
	app.Schedule(func(_ context.Context, s *schedule.Schedule) {
		if days := cfg.PurgeAfterDays; days > 0 {
			s.Command("passport:purge", "--days="+strconv.Itoa(days)).Daily()
		}
		if days := cfg.PruneRegisteredClientsAfterDays; days > 0 {
			s.Command("passport:prune-clients", "--days="+strconv.Itoa(days), "--force").Weekly()
		}
	})

	app.Web(func(route *routing.Router, _ *config.Config) {
		route.Get("/oauth/authorize", p.showAuthorization).
			Middleware(promptNone{}, auth.Authenticate{}).
			Name("passport.authorizations.show")
		route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
			route.Post("/oauth/authorize", p.approve).Name("passport.authorizations.approve")
			route.Post("/oauth/authorize/deny", p.deny).Name("passport.authorizations.deny")
			route.Delete("/oauth/authorize", p.deny)
			route.Get("/oauth/device", showDevice).Name("passport.device")
			route.Get("/oauth/device/authorize", p.showDeviceAuthorization).
				Middleware(middleware.ThrottlePerMinute(10).WithBucket("passport.device")).
				Name("passport.device.authorizations.show")
			route.Post("/oauth/device/authorize", p.approveDevice).Name("passport.device.authorizations.approve")
			route.Post("/oauth/device/authorize/deny", p.denyDevice).Name("passport.device.authorizations.deny")
			route.Delete("/oauth/device/authorize", p.denyDevice)
			route.Get("/oauth/connections", p.connections).Name("passport.connections.index")
			route.Delete("/oauth/connections/{client}", p.disconnect).Name("passport.connections.destroy")
		})
	})
	app.Bare(func(route *routing.Router, _ *config.Config) {
		// Not throttled by IP: hosted clients such as claude.ai refresh for many
		// users from a few addresses, and codes and refresh tokens are too long
		// to guess.
		route.Post("/oauth/token", issueToken).Name("passport.token")
		route.Post("/oauth/revoke", revokeToken).Name("passport.token.revoke")
		route.Post("/oauth/device/code", requestDeviceCode).
			Middleware(middleware.ThrottlePerMinute(30).WithBucket("passport.device.code")).
			Name("passport.device.code")
		if cfg.Registration.Enabled {
			route.Post("/oauth/register", registerClient).
				Middleware(middleware.ThrottlePerMinute(10).WithBucket("passport.register")).
				Name("passport.register")
		}
		route.Get("/.well-known/oauth-authorization-server", showMetadata)
		route.Get("/.well-known/oauth-authorization-server/{path...}", showMetadata)
		route.Get("/.well-known/jwks.json", showJWKS)
	})

	return nil
}

var _ laravel.Package = (*Passport[auth.Authenticatable])(nil)
