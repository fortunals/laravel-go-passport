package passport_test

import (
	"net/http"
	"net/url"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func TestScopeChecksDropTokensOfUsersWhoMayNoLongerConnect(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "mcp:use")
	accessToken := tokens["access_token"]
	api(client, "/api/write", accessToken).AssertOK()

	if _, err := model.Query[User]().WhereEq("id", user.ID).Update(client.Context(), db.Values{"email": "blocked@example.com"}); err != nil {
		t.Fatal(err)
	}

	api(client, "/api/write", accessToken).AssertUnauthorized()
	api(client, "/api/token", accessToken).AssertUnauthorized()
	api(client, "/mcp/tools/show-orders", accessToken).AssertUnauthorized()
}

func TestScopeChecksDropTokensOfDeletedUsers(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	client.Command("passport:client --personal").AssertSuccessful()
	token, err := passport.CreateToken(client.Context(), user.ID, "Script", passport.AllScopes)
	if err != nil {
		t.Fatal(err)
	}

	if err := model.Delete(client.Context(), user); err != nil {
		t.Fatal(err)
	}

	api(client, "/api/write", token.PlainText).AssertUnauthorized()
}

func TestAVerifierForACodeWithoutAChallengeIsRefused(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	output := client.CommandArgs([]string{"passport:client", "--name", "Web", "--redirect-uri", redirectURI}).AssertSuccessful()
	web, err := model.Query[passport.Client]().WhereEq("name", "Web").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	uri := "/oauth/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {web.ID.String()},
		"redirect_uri":  {redirectURI},
		"scope":         {"mcp:read"},
	}.Encode()
	_, authToken := consent(t, client, user, uri)
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	client.Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {web.ID.String()},
		"client_secret": {secretIn(t, output.Stderr)},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestPublicClientsThatRedirectToTheMachineAlwaysShowConsent(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	loopback := "http://127.0.0.1:8123/callback"
	client.CommandArgs([]string{"passport:client", "--name", "CLI", "--public", "--skip-consent", "--redirect-uri", loopback}).AssertSuccessful()
	cli, err := model.Query[passport.Client]().WhereEq("name", "CLI").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	uri := "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {cli.ID.String()},
		"redirect_uri":          {loopback},
		"scope":                 {"mcp:read"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	_, authToken := consent(t, client, user, uri)
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")
	client.Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cli.ID.String()},
		"code":          {code},
		"redirect_uri":  {loopback},
		"code_verifier": {verifier},
	}).AssertOK()

	// Approved before, with a live token, but consent shows again.
	consent(t, client, user, uri)
}

func TestAnyRedirectDomainDoesntMakeAnOpenRedirect(t *testing.T) {
	client := newAppWith(t, func(cfg *passport.Config) { cfg.Registration.RedirectDomains = []string{"*"} })
	evil := "https://evil.example/"
	res := client.PostJSON("/oauth/register", map[string]any{"client_name": "Evil", "redirect_uris": []string{evil}}).AssertCreated()
	clientID := res.JSON[map[string]any]()["client_id"].(string)

	query := func(extra url.Values) string {
		values := url.Values{"client_id": {clientID}, "redirect_uri": {evil}}
		for key, value := range extra {
			values[key] = value
		}

		return "/oauth/authorize?" + values.Encode()
	}

	// A signed-in user, with a request that fails validation.
	client.ActingAs(taylor(t, client)).Get(query(url.Values{"response_type": {"token"}})).AssertBadRequest()
	// A guest, with prompt=none, which answers before the login page.
	client.NewBrowser().Get(query(url.Values{"response_type": {"code"}, "prompt": {"none"}})).AssertBadRequest()
}

func TestWrongClientSecretsAreLimited(t *testing.T) {
	client := newApp(t)
	client.CommandArgs([]string{"passport:client", "--name", "Reports", "--client-credentials"}).AssertSuccessful()
	reports, err := model.Query[passport.Client]().WhereEq("name", "Reports").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	wrong := url.Values{"grant_type": {"client_credentials"}, "client_id": {reports.ID.String()}, "client_secret": {"wrong"}}

	for range 10 {
		client.Post("/oauth/token", wrong).AssertUnauthorized()
	}
	client.Post("/oauth/token", wrong).AssertStatus(http.StatusTooManyRequests).AssertJSONPath("error", "invalid_client")
}
