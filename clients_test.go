package passport_test

import (
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func TestRegistrationCreatesAPublicClient(t *testing.T) {
	client := newApp(t)

	res := client.PostJSON("/oauth/register", map[string]any{
		"client_name":   "Claude",
		"redirect_uris": []string{redirectURI},
		"logo_uri":      "https://claude.ai/logo.png",
	}).AssertCreated().
		AssertJSONPath("client_name", "Claude").
		AssertJSONPath("token_endpoint_auth_method", "none").
		AssertJSONPath("grant_types", []string{"authorization_code", "refresh_token"}).
		AssertJSONPath("logo_uri", "https://claude.ai/logo.png").
		AssertJSONMissingPath("client_secret")

	registered, err := passport.FindClient(client.Context(), res.JSON[map[string]any]()["client_id"].(string))
	if err != nil || registered == nil {
		t.Fatalf("the client wasn't stored: %v", err)
	}
	if !registered.Registered || registered.Confidential() {
		t.Errorf("the client is registered %v and confidential %v, want a registered public client", registered.Registered, registered.Confidential())
	}
}

func TestRegistrationRefusesRedirectsOffThePermittedDomains(t *testing.T) {
	client := newApp(t)

	for _, uris := range [][]string{
		{"https://claude.ai.evil.com/cb"},
		{"https://user:pass@claude.ai/cb"},
		{"https://claude.ai/cb#fragment"},
		{"javascript:alert(1)"},
		{"https://claude.ai/" + strings.Repeat("a", 1025)},
		slicesRepeat("https://claude.ai/cb", 11),
		{},
	} {
		client.PostJSON("/oauth/register", map[string]any{"client_name": "Evil", "redirect_uris": uris}).
			AssertBadRequest().
			AssertJSONPath("error", "invalid_redirect_uri")
	}

	client.AssertDatabaseEmpty("oauth_clients")
}

func slicesRepeat(value string, n int) []string {
	values := make([]string, n)
	for i := range values {
		values[i] = value
	}

	return values
}

func TestRegistrationIsThrottled(t *testing.T) {
	client := newApp(t)

	for range 10 {
		register(t, client)
	}
	client.PostJSON("/oauth/register", map[string]any{"redirect_uris": []string{redirectURI}}).AssertTooManyRequests()
}

func TestRegistrationCanBeTurnedOff(t *testing.T) {
	client := newAppWith(t, func(cfg *passport.Config) { cfg.Registration.Enabled = false })

	client.PostJSON("/oauth/register", map[string]any{"redirect_uris": []string{redirectURI}}).AssertNotFound()
	client.Get("/.well-known/oauth-authorization-server").AssertJSONMissingPath("registration_endpoint")
}

func TestFirstPartyClientsSkipConsentButRegisteredOnesNeverDo(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	client.CommandArgs([]string{"passport:client", "--name", "Mobile", "--public", "--skip-consent", "--redirect-uri", redirectURI}).AssertSuccessful()
	mobile, err := model.Query[passport.Client]().First(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	res := client.ActingAs(user).Get(authorizeURL(mobile.ID.String(), "mcp:use"))
	if param(t, res, "code") == "" {
		t.Errorf("a first-party client got no code without consent")
	}

	registered := register(t, client)
	if _, err := model.Query[passport.Client]().WhereEq("registered", true).Update(client.Context(), db.Values{"skips_consent": true}); err != nil {
		t.Fatal(err)
	}
	consent(t, client, user, authorizeURL(registered, "mcp:use"))
}

func TestAFirstPartyClientAlreadyGrantedSkipsConsent(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	client.CommandArgs([]string{"passport:client", "--name", "Desktop", "--public", "--redirect-uri", redirectURI}).AssertSuccessful()
	desktop, err := model.Query[passport.Client]().First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	uri := authorizeURL(desktop.ID.String(), "mcp:use")
	_, authToken := consent(t, client, user, uri)
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")
	exchange(client, desktop.ID.String(), code).AssertOK()

	if param(t, client.ActingAs(user).Get(uri), "code") == "" {
		t.Errorf("a client granted before asked for consent again")
	}
	consent(t, client, user, uri+"&prompt=consent")
}

func TestConfidentialClientsGetTokensForThemselves(t *testing.T) {
	client := newApp(t)
	output := client.CommandArgs([]string{"passport:client", "--name", "Reports", "--client-credentials"}).AssertSuccessful()
	reports, err := model.Query[passport.Client]().First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	secret := secretIn(t, output.Stderr)

	client.Post("/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {reports.ID.String()},
		"client_secret": {"wrong"},
	}).AssertUnauthorized()

	basic := base64.StdEncoding.EncodeToString([]byte(reports.ID.String() + ":" + secret))
	tokens := client.WithHeader("Authorization", "Basic "+basic).
		Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"mcp:read"}}).
		AssertOK().
		AssertJSONMissingPath("refresh_token")
	accessToken := tokens.JSON[map[string]any]()["access_token"]

	api(client, "/api/token", accessToken).AssertOK().AssertJSONPath("user_id", nil)
	api(client, "/api/me", accessToken).AssertUnauthorized()
	api(client, "/api/service", accessToken).AssertOK()
}

func TestClientOnlyRoutesRefuseUserTokensAndMissingScopes(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "mcp:use")

	api(client, "/api/service", tokens["access_token"]).AssertUnauthorized()

	output := client.CommandArgs([]string{"passport:client", "--name", "Reports", "--client-credentials"}).AssertSuccessful()
	reports, err := model.Query[passport.Client]().WhereEq("name", "Reports").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	writeOnly := client.Post("/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {reports.ID.String()},
		"client_secret": {secretIn(t, output.Stderr)},
		"scope":         {"mcp:write"},
	}).AssertOK().JSON[map[string]any]()["access_token"]

	api(client, "/api/service", writeOnly).AssertForbidden()
}

// secretIn returns the client secret passport:client printed.
func secretIn(t testing.TB, output string) string {
	t.Helper()
	_, after, found := strings.Cut(output, "Client secret")
	fields := strings.Fields(after)
	if !found || len(fields) == 0 {
		t.Fatalf("the command printed no secret: %s", output)
	}

	return fields[0]
}

func TestRevokedClientsLoseTheirTokens(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")

	if _, err := model.Query[passport.Client]().WhereEq("id", uuid.MustParse(clientID)).Update(client.Context(), db.Values{"revoked": true}); err != nil {
		t.Fatal(err)
	}

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
}

func TestPruningDeletesOldRegisteredClientsWithoutLiveTokens(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	connected, _ := connect(t, client, user, "mcp:use")
	abandoned := register(t, client)
	client.Travel(time.Minute)

	client.Command("passport:prune-clients --days=0").AssertSuccessful()
	client.AssertDatabaseCount("oauth_clients", 2)

	client.Command("passport:prune-clients --days=0 --force").AssertSuccessful()
	for id, want := range map[string]bool{connected: true, abandoned: false} {
		found, err := passport.FindClient(client.Context(), id)
		if err != nil || (found != nil) != want {
			t.Errorf("client %s is kept %v, want %v (%v)", id, found != nil, want, err)
		}
	}
}

func TestPurgingKeepsTokensThatCanStillBeRefreshed(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")
	refresh(client, clientID, tokens["refresh_token"].(string)).AssertOK()
	client.Travel(time.Minute)

	client.Command("passport:purge --days=0").AssertSuccessful()

	client.AssertDatabaseCount("oauth_access_tokens", 1)
	client.AssertDatabaseCount("oauth_refresh_tokens", 1)
}

func TestKeysAreWrittenOnceUnlessForced(t *testing.T) {
	base := t.TempDir()
	client := newApp(t, laraveltest.Env(map[string]string{"APP_BASE_PATH": base}))

	client.Command("passport:keys").AssertSuccessful()
	private, err := os.ReadFile(filepath.Join(base, "storage", "oauth-private.key"))
	if err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(filepath.Join(base, "storage", "oauth-public.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(base, "storage", "oauth-private.key")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the private key's mode is %v, want 0600", info.Mode().Perm())
	}
	if _, err := passport.KeysFromPEM(string(private), string(public)); err != nil {
		t.Errorf("the keys don't load: %v", err)
	}

	client.Command("passport:keys").AssertFailed()
	client.Command("passport:keys --force").AssertSuccessful()
}

func TestInstallCreatesTheKeysAndThePersonalAccessClientOnce(t *testing.T) {
	base := t.TempDir()
	client := newApp(t, laraveltest.Env(map[string]string{"APP_BASE_PATH": base}))

	client.Command("passport:install").AssertSuccessful()
	if _, err := os.Stat(filepath.Join(base, "storage", "oauth-private.key")); err != nil {
		t.Fatalf("install wrote no private key: %v", err)
	}
	if _, err := passport.PersonalAccessClient(client.Context()); err != nil {
		t.Fatalf("install made no personal access client: %v", err)
	}

	client.Command("passport:install").AssertSuccessful().
		AssertErrorOutputContains("already exist")
	client.AssertDatabaseCount("oauth_clients", 1)
}

func TestPurgingCanTargetRevokedOrExpiredTokens(t *testing.T) {
	client := newAppWith(t, func(cfg *passport.Config) { cfg.PersonalAccessTokenLifetime = time.Hour })
	user := taylor(t, client)
	client.Command("passport:client --personal").AssertSuccessful()
	ctx := client.Context()
	if _, err := passport.CreateToken(ctx, user.ID, "Expires"); err != nil {
		t.Fatal(err)
	}
	revoked, err := passport.CreateToken(ctx, user.ID, "Revoked")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := passport.RevokeToken(ctx, user.ID, revoked.Token.ID); err != nil {
		t.Fatal(err)
	}
	client.Travel(3 * time.Hour)

	client.Command("passport:purge --revoked --hours=1").AssertSuccessful()
	client.AssertDatabaseCount("oauth_access_tokens", 1)
	client.AssertDatabaseMissing("oauth_access_tokens", db.Values{"id": revoked.Token.ID})

	client.Command("passport:purge --expired --hours=1").AssertSuccessful()
	client.AssertDatabaseEmpty("oauth_access_tokens")
}
