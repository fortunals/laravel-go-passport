// Package textids_test covers users whose IDs are text. It's a package of its
// own because Config.TextUserIDs changes the tables, and a package's tests
// share one database.
package textids_test

import (
	"cmp"
	"context"
	"net/url"
	"os"
	"testing"
	"time"
	"uuid"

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
	"github.com/reusserdesign/laravel-go-passport/migrations"
	"github.com/reusserdesign/laravel-go-passport/passporttest"
)

// The PKCE pair from RFC 7636, appendix B.
const (
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	redirectURI = "https://claude.ai/api/mcp/auth_callback"
)

// Member is a user whose ID is text, not an integer.
type Member struct {
	ID            string    `json:"id" db:",uuid"`
	Email         string    `json:"email"`
	Password      *string   `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (m Member) AuthIdentifier() string { return m.ID }

func (m Member) AuthPassword() string { return valueOf(m.Password) }

func (m Member) AuthRememberToken() string { return valueOf(m.RememberToken) }

func valueOf(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

func createMembersTable(ctx context.Context) error {
	return schema.Create(ctx, "members", func(table *schema.Blueprint) {
		table.String("id").Length(36).Primary()
		table.String("email").Unique()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamps()
	})
}

// newMemberApp builds a host application whose users have text IDs.
func newMemberApp(t testing.TB) (*laraveltest.Client, *Member) {
	t.Helper()
	showMember := func(r *web.Request) *web.Response {
		member := r.User[Member]()

		return web.JSON(map[string]any{"id": member.ID, "email": member.Email})
	}
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		// No Config.TextUserIDs: Passport sees that Member's ID is text.
		Packages:   []laravel.Package{passport.New[Member]()},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_members_table", Run: createMembersTable}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[Member]{})
			m.Web.Append(inertia.Middleware{})
			m.Web.Append(passport.CreateFreshAPIToken{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/login", func(*web.Request) *web.Response { return web.Text("Log in") }).Name("login")
				route.Get("/home", func(*web.Request) *web.Response { return web.Text("Home") })
			},
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(passport.Authenticate[Member]()).Get("/api/me", showMember)
				route.Middleware(passport.RequireAny()).Get("/api/token", func(r *web.Request) *web.Response {
					token, err := passport.TokenOf(r)
					if err != nil {
						return web.Fail(err)
					}

					return web.JSON(map[string]any{"user_id": token.UserID})
				})
			},
		},
	},
		laraveltest.Env(map[string]string{"DATABASE_URL": cmp.Or(os.Getenv("PASSPORT_TEST_DATABASE_URL"), "sqlite::memory:")}),
		laraveltest.RefreshDatabase,
	)

	member := Member{Email: "taylor@example.com"}
	if err := model.Create(client.Context(), &member); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(member.ID); err != nil {
		t.Fatalf("the member's ID %q isn't a UUID", member.ID)
	}

	return client, &member
}

// api calls path with token, from a browser of its own, so no session user
// leaks in.
func api(client *laraveltest.Client, path string, token any) *webtest.Response {
	return client.NewBrowser().WithHeader("Accept", "application/json").WithToken(token.(string)).Get(path)
}

func TestAUserWithATextIDConnectsAClientAndRefreshesItsToken(t *testing.T) {
	client, member := newMemberApp(t)
	registered := client.PostJSON("/oauth/register", map[string]any{"client_name": "Claude", "redirect_uris": []string{redirectURI}}).AssertCreated()
	clientID := registered.JSON[map[string]any]()["client_id"].(string)

	screen := client.ActingAs(member).WithHeader("X-Inertia", "true").Get("/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"mcp:use"},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()).AssertOK()
	approved := client.ActingAs(member).Post("/oauth/authorize", url.Values{"auth_token": {screen.Prop[string]("authToken")}})
	location, err := url.Parse(approved.Header.Get("Location"))
	if err != nil || location.Query().Get("code") == "" {
		t.Fatalf("approving didn't redirect with a code: %q (status %d)", approved.Header.Get("Location"), approved.Status)
	}
	tokens := client.Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {location.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}).AssertOK().JSON[map[string]any]()

	api(client, "/api/me", tokens["access_token"]).AssertOK().AssertJSONPath("id", member.ID)
	api(client, "/api/token", tokens["access_token"]).AssertOK().AssertJSONPath("user_id", member.ID)

	refreshed := client.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {tokens["refresh_token"].(string)},
	}).AssertOK().JSON[map[string]any]()
	api(client, "/api/me", refreshed["access_token"]).AssertOK().AssertJSONPath("id", member.ID)
	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()

	connections, err := passport.Connections(client.Context(), member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(connections) != 1 || connections[0].ClientID.String() != clientID {
		t.Fatalf("the member's connections are %+v, want the one client", connections)
	}
	if err := passport.Disconnect(client.Context(), member.ID, connections[0].ClientID); err != nil {
		t.Fatal(err)
	}
	api(client, "/api/me", refreshed["access_token"]).AssertUnauthorized()
}

func TestAUserWithATextIDApprovesADevice(t *testing.T) {
	client, member := newMemberApp(t)
	client.Command("passport:client --device --public --name=TV").AssertSuccessful()
	device, err := model.Query[passport.Client]().WhereEq("name", "TV").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	clientID := device.ID.String()
	codes := client.Post("/oauth/device/code", url.Values{
		"client_id": {clientID},
		"scope":     {"mcp:read"},
	}).AssertOK().JSON[map[string]any]()

	browser := client.ActingAs(member).WithHeader("X-Inertia", "true")
	screen := browser.Get("/oauth/device/authorize?user_code=" + url.QueryEscape(codes["user_code"].(string))).
		AssertOK().AssertInertia("oauth/authorize")
	browser.Post("/oauth/device/authorize", url.Values{"auth_token": {screen.Prop[string]("authToken")}}).
		AssertOK().AssertInertia("oauth/device").AssertProp("status", "approved")

	tokens := client.Post("/oauth/token", url.Values{
		"grant_type":  {passport.GrantDeviceCode},
		"client_id":   {clientID},
		"device_code": {codes["device_code"].(string)},
	}).AssertOK().JSON[map[string]any]()
	api(client, "/api/me", tokens["access_token"]).AssertOK().AssertJSONPath("id", member.ID)
}

func TestAUserWithATextIDOwnsAClient(t *testing.T) {
	client, member := newMemberApp(t)
	client.Command("passport:client --device --public --name=TV --user=" + member.ID).AssertSuccessful()

	created, err := model.Query[passport.Client]().WhereEq("name", "TV").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if created.UserID == nil || *created.UserID != member.ID {
		t.Errorf("the client's user ID is %v, want %q", created.UserID, member.ID)
	}
}

func TestAUserWithATextIDHoldsPersonalAccessTokens(t *testing.T) {
	client, member := newMemberApp(t)
	client.Command("passport:client --personal").AssertSuccessful()

	token, err := passport.CreateToken(client.Context(), member.ID, "Script", "mcp:read")
	if err != nil {
		t.Fatal(err)
	}
	api(client, "/api/me", token.PlainText).AssertOK().AssertJSONPath("email", "taylor@example.com")

	held, err := passport.Tokens(client.Context(), member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0].UserID == nil || *held[0].UserID != member.ID {
		t.Fatalf("the member's tokens are %+v, want the one made", held)
	}

	revoked, err := passport.RevokeToken(client.Context(), member.ID, token.Token.ID)
	if err != nil || !revoked {
		t.Fatalf("RevokeToken returned %v, %v", revoked, err)
	}
	api(client, "/api/me", token.PlainText).AssertUnauthorized()
}

func TestAUserWithATextIDUsesTheAPICookieAndTestTokens(t *testing.T) {
	client, member := newMemberApp(t)

	home := client.ActingAs(member).Get("/home").AssertOK()
	client.WithHeader("X-CSRF-TOKEN", home.Request.Session().Token()).Get("/api/me").AssertOK().AssertJSONPath("id", member.ID)

	passporttest.ActingAs(t, client.NewBrowser(), member, "mcp:read").Get("/api/me").AssertOK().AssertJSONPath("id", member.ID)
}

func TestUserIDsStoredAsIntegersSurviveBecomingText(t *testing.T) {
	client, _ := newMemberApp(t)
	ctx := client.Context()
	client.Command("passport:client --personal").AssertSuccessful()
	personal, err := passport.PersonalAccessClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Table("oauth_access_tokens").WhereEq("id", "stored-before").Delete(ctx)
		_, _ = db.Table("oauth_clients").WhereEq("id", personal.ID).Delete(ctx)
		_ = migrations.TextUserIDs.Run(ctx)
	})

	err = schema.Alter(ctx, "oauth_access_tokens", func(table *schema.Blueprint) {
		table.BigInteger("user_id").Nullable().Change().Using("user_id::bigint")
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	err = db.Table("oauth_access_tokens").Insert(ctx, db.Values{
		"id":         "stored-before",
		"user_id":    int64(42),
		"client_id":  personal.ID,
		"scopes":     db.NewJSON([]string{"mcp:read"}),
		"revoked":    false,
		"created_at": now,
		"updated_at": now,
		"expires_at": now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := migrations.TextUserIDs.Run(ctx); err != nil {
		t.Fatal(err)
	}

	held, err := passport.Tokens(ctx, int64(42))
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0].ID != "stored-before" || *held[0].UserID != "42" {
		t.Fatalf("the user's tokens are %+v, want the one stored before", held)
	}
}
