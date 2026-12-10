package passport_test

import (
	"cmp"
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// The PKCE pair from RFC 7636, appendix B.
const (
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	redirectURI = "https://claude.ai/api/mcp/auth_callback"
)

type User struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Email         string    `json:"email"`
	Password      *string   `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (u User) AuthIdentifier() string {
	return strconv.FormatInt(u.ID, 10)
}

func (u User) AuthPassword() string {
	if u.Password == nil {
		return ""
	}

	return *u.Password
}

func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

func (u User) MayConnect(_ context.Context, _ *passport.Client) bool {
	return u.Email != "blocked@example.com"
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamps()
	})
}

// newApp builds a host application: a User model, Passport, and API and MCP
// routes that take its tokens.
func newApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return newAppWith(t, nil, with...)
}

func newAppWith(t testing.TB, configure func(cfg *passport.Config), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	var changes []func(cfg *passport.Config)
	if configure != nil {
		changes = append(changes, configure)
	}

	return newAppFor(t, passport.New[User](changes...), with...)
}

// newAppFor builds the host application around a Passport the test set up.
func newAppFor(t testing.TB, pkg *passport.Passport[User], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		// PASSPORT_TEST_DATABASE_URL runs the tests on another database, such as
		// a Postgres or MySQL database kept for them, which they wipe.
		laraveltest.Env(map[string]string{"DATABASE_URL": cmp.Or(os.Getenv("PASSPORT_TEST_DATABASE_URL"), "sqlite::memory:")}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Packages:   []laravel.Package{pkg},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
			m.Web.Append(inertia.Middleware{})
			m.Web.Append(passport.CreateFreshAPIToken{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/login", func(*web.Request) *web.Response { return web.Text("Log in") }).Name("login")
				route.Get("/home", func(*web.Request) *web.Response { return web.Text("Home") })
			},
			Bare: func(route *routing.Router, _ *config.Config) {
				guarded := passport.Authenticate[User]()
				route.Middleware(guarded).Get("/api/me", me)
				route.Middleware(passport.RequireAny()).Get("/api/token", showToken)
				route.Middleware(passport.RequireAll("mcp:write")).Get("/api/write", showToken)
				route.Middleware(passport.RequireClient("mcp:read")).Get("/api/service", showToken)
				route.Middleware(guarded).Get("/mcp/app", me)
				route.Middleware(guarded).Get("/mcp/other", me)
				route.Middleware(guarded).Get("/mcp/tools/{name}", callTool)
			},
		},
	}, with...)
}

func me(r *web.Request) *web.Response {
	user := r.User[User]()

	return web.JSON(map[string]any{"id": user.ID, "email": user.Email})
}

func showToken(r *web.Request) *web.Response {
	token, err := passport.TokenOf(r)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"user_id": token.UserID, "scopes": token.Scopes, "can_write": token.Can("mcp:write")})
}

// callTool calls a tool as an MCP server's per-tool hook would. Tools named
// show-* are read-only.
func callTool(r *web.Request) *web.Response {
	name := r.PathValue("name")
	if err := passport.AuthorizeTool(r, name, strings.HasPrefix(name, "show-")); err != nil {
		return web.Fail(err)
	}

	return web.Text("called")
}

func createUser(t testing.TB, client *laraveltest.Client, email string) *User {
	t.Helper()
	user := User{Name: "Taylor", Email: email}
	if err := model.Create(client.Context(), &user); err != nil {
		t.Fatal(err)
	}

	return &user
}

func taylor(t testing.TB, client *laraveltest.Client) *User {
	return createUser(t, client, "taylor@example.com")
}

// register registers a client the way Claude does, returning its ID.
func register(t testing.TB, client *laraveltest.Client) string {
	t.Helper()
	body := map[string]any{"client_name": "Claude", "redirect_uris": []string{redirectURI}}
	res := client.PostJSON("/oauth/register", body).AssertCreated()

	return res.JSON[map[string]any]()["client_id"].(string)
}

func authorizeURL(clientID, scope string) string {
	return "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
}

// consent opens the consent screen as user, returning the response and its
// authToken.
func consent(t testing.TB, client *laraveltest.Client, user *User, uri string) (*webtest.Response, string) {
	t.Helper()
	res := client.ActingAs(user).WithHeader("X-Inertia", "true").Get(uri).AssertOK()

	return res, res.Prop[string]("authToken")
}

func approve(client *laraveltest.Client, user *User, form url.Values) *webtest.Response {
	return client.ActingAs(user).Post("/oauth/authorize", form)
}

// param returns a query parameter of the redirect's Location.
func param(t testing.TB, res *webtest.Response, name string) string {
	t.Helper()
	location := res.Header.Get("Location")
	if len(res.Redirects) > 0 {
		location = res.Redirects[0].Header.Get("Location")
	}
	parsed, err := url.Parse(location)
	if err != nil || location == "" {
		t.Fatalf("the response doesn't redirect to a URL: %q (status %d, body %s)", location, res.Status, res.Body)
	}

	return parsed.Query().Get(name)
}

// connect walks the whole flow: register, consent, approve, and exchange the
// code. It returns the client ID and the token response.
func connect(t testing.TB, client *laraveltest.Client, user *User, scope string) (string, map[string]any) {
	t.Helper()
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, scope))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")
	tokens := exchange(client, clientID, code).AssertOK()

	return clientID, tokens.JSON[map[string]any]()
}

func exchange(client *laraveltest.Client, clientID, code string) *webtest.Response {
	return client.Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
}

func refresh(client *laraveltest.Client, clientID, refreshToken string) *webtest.Response {
	return client.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	})
}

// api calls path with token, from a browser of its own, so no session user
// leaks in.
func api(client *laraveltest.Client, path string, token any) *webtest.Response {
	return client.NewBrowser().WithHeader("Accept", "application/json").WithToken(token.(string)).Get(path)
}
