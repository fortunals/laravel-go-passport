package passport_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
)

func TestDiscoveryNamesEveryEndpoint(t *testing.T) {
	client := newApp(t)

	client.Get("/.well-known/oauth-authorization-server").AssertOK().
		AssertJSONPath("issuer", "http://localhost").
		AssertJSONPath("authorization_endpoint", "http://localhost/oauth/authorize").
		AssertJSONPath("token_endpoint", "http://localhost/oauth/token").
		AssertJSONPath("registration_endpoint", "http://localhost/oauth/register").
		AssertJSONPath("code_challenge_methods_supported", []string{"S256"}).
		AssertJSONPath("scopes_supported", []string{"mcp:use", "mcp:read", "mcp:write"})

	client.Get("/.well-known/oauth-authorization-server/mcp/weather").AssertOK().
		AssertJSONPath("token_endpoint", "http://localhost/oauth/token")

	client.Get("/.well-known/jwks.json").AssertOK().
		AssertJSONPath("keys.0.kty", "RSA").
		AssertJSONPath("keys.0.alg", "RS256")
}

func TestAUserConnectsAClientAndItsTokenReachesTheAPI(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)

	screen, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	screen.AssertInertia("oauth/authorize").
		AssertProp("client.name", "Claude").
		AssertProp("client.redirectHost", "claude.ai").
		AssertProp("scopes.0.id", "mcp:use")

	approved := approve(client, user, url.Values{"auth_token": {authToken}})
	approved.AssertRedirectContains(redirectURI)
	if state := param(t, approved, "state"); state != "xyz" {
		t.Errorf("the state is %q, want xyz", state)
	}

	tokens := exchange(client, clientID, param(t, approved, "code")).AssertOK().
		AssertHeader("Cache-Control", "no-store").
		AssertJSONPath("token_type", "Bearer").
		AssertJSONPath("scope", "mcp:use")
	accessToken := tokens.JSON[map[string]any]()["access_token"]

	api(client, "/api/me", accessToken).AssertOK().AssertJSONPath("email", "taylor@example.com")
	api(client, "/api/write", accessToken).AssertOK().AssertJSONPath("can_write", true)
}

func TestACodeWorksOnceAndReusingItEndsTheGrant(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()
	exchange(client, clientID, code).AssertBadRequest().AssertJSONPath("error", "invalid_grant")

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
}

func TestAnExpiredCodeIsRefused(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	client.Travel(11 * time.Minute)

	exchange(client, clientID, code).AssertBadRequest().AssertJSONPath("error_description", "The authorization code has expired.")
}

func TestTheCodeVerifierMustMatchTheChallenge(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	client.Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {strings.Repeat("x", 43)},
	}).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestPublicClientsMustUsePKCE(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	uri := "/oauth/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"state":         {"xyz"},
	}.Encode()

	res := client.ActingAs(user).Get(uri).AssertFound()
	if param(t, res, "error") != "invalid_request" || param(t, res, "state") != "xyz" {
		t.Errorf("the redirect is %q, want invalid_request with the state", res.Header.Get("Location"))
	}
}

func TestAnUnregisteredRedirectURIGetsAnErrorPageNotARedirect(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	uri := strings.Replace(authorizeURL(clientID, "mcp:use"), url.QueryEscape(redirectURI), url.QueryEscape("https://evil.example/cb"), 1)

	client.ActingAs(user).Get(uri).AssertBadRequest().AssertHeaderMissing("Location")
}

func TestUnknownScopesGoBackToTheClient(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)

	res := client.ActingAs(user).Get(authorizeURL(clientID, "admin"))
	if got := param(t, res, "error"); got != "invalid_scope" {
		t.Errorf("the error is %q, want invalid_scope", got)
	}
}

func TestGuestsGoToTheLoginPageFirst(t *testing.T) {
	client := newApp(t)
	taylor(t, client)
	clientID := register(t, client)

	client.WithoutRedirects().Get(authorizeURL(clientID, "mcp:use")).AssertRedirect("/login")

	res := client.Get(authorizeURL(clientID, "mcp:use") + "&prompt=none")
	if got := param(t, res, "error"); got != "login_required" {
		t.Errorf("the error is %q, want login_required", got)
	}
}

func TestDenyingTellsTheClient(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))

	res := client.ActingAs(user).Post("/oauth/authorize/deny", url.Values{"auth_token": {authToken}})
	if param(t, res, "error") != "access_denied" || param(t, res, "state") != "xyz" {
		t.Errorf("the redirect is %q, want access_denied with the state", res.Header.Get("Location"))
	}
}

func TestTwoOpenConsentScreensBothWork(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, first := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	_, second := consent(t, client, user, authorizeURL(clientID, "mcp:use"))

	approve(client, user, url.Values{"auth_token": {first}}).AssertFound()
	approve(client, user, url.Values{"auth_token": {second}}).AssertFound()
}

func TestAStaleConsentScreenGetsTheExpiredPage(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	approve(client, user, url.Values{"auth_token": {authToken}})

	client.ActingAs(user).WithHeader("X-Inertia", "true").Post("/oauth/authorize", url.Values{"auth_token": {authToken}}).
		AssertConflict().
		AssertInertia("oauth/authorize-expired")
}

func TestAnotherUserCantApproveTheConsentScreen(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	other := createUser(t, client, "other@example.com")
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))

	client.ActingAs(other).WithHeader("X-Inertia", "true").Post("/oauth/authorize", url.Values{"auth_token": {authToken}}).
		AssertStatus(http.StatusConflict)
}

func TestUsersCanApproveReadOnlyAccess(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	screen, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	screen.AssertProp("includedScopes.2.id", "mcp:read")

	approved := approve(client, user, url.Values{"auth_token": {authToken}, "scope": {"mcp:read"}})
	tokens := exchange(client, clientID, param(t, approved, "code")).AssertJSONPath("scope", "mcp:read")
	accessToken := tokens.JSON[map[string]any]()["access_token"]

	api(client, "/api/token", accessToken).AssertOK().AssertJSONPath("can_write", false)
	api(client, "/api/write", accessToken).AssertForbidden().AssertHeaderContains("WWW-Authenticate", "insufficient_scope")
}

func TestApprovingCanOnlyNarrowTheScopes(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:read"))

	approve(client, user, url.Values{"auth_token": {authToken}, "scope": {"mcp:write"}}).AssertBadRequest()
}

func TestTokensStopWorkingWhenTheirUserMayNoLongerConnect(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "mcp:use")

	if err := model.Update(client.Context(), user, db.Values{"email": "blocked@example.com"}); err != nil {
		t.Fatal(err)
	}

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
}

func TestUsersWhoMayNotConnectAreRefused(t *testing.T) {
	client := newApp(t)
	blocked := createUser(t, client, "blocked@example.com")
	clientID := register(t, client)

	client.ActingAs(blocked).Get(authorizeURL(clientID, "mcp:use")).AssertForbidden()
}

func TestRefreshTokensRotateAndAReusedOneEndsTheGrant(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")
	first := tokens["refresh_token"].(string)

	refreshed := refresh(client, clientID, first).AssertOK().AssertJSONPath("scope", "mcp:use").JSON[map[string]any]()

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
	api(client, "/api/me", refreshed["access_token"]).AssertOK()

	refresh(client, clientID, first).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
	api(client, "/api/me", refreshed["access_token"]).AssertUnauthorized()
	refresh(client, clientID, refreshed["refresh_token"].(string)).AssertBadRequest()
}

func TestARefreshCanNarrowTheScopesButNotWidenThem(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")

	client.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {tokens["refresh_token"].(string)},
		"scope":         {"mcp:read"},
	}).AssertOK().AssertJSONPath("scope", "mcp:read")

	_, readOnly := connect(t, client, user, "mcp:read")
	client.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {readOnly["refresh_token"].(string)},
		"scope":         {"mcp:write"},
	}).AssertBadRequest()
}

func TestAnotherClientCantUseTheCode(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	other := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	exchange(client, other, code).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestUnknownClientsFailToAuthenticate(t *testing.T) {
	client := newApp(t)

	client.Post("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"nope"}, "code": {"x"}}).
		AssertUnauthorized().
		AssertJSONPath("error", "invalid_client")
}

func TestRevokedTokensStopWorking(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")

	client.Post("/oauth/revoke", url.Values{"client_id": {clientID}, "token": {tokens["access_token"].(string)}}).AssertOK()

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
	refresh(client, clientID, tokens["refresh_token"].(string)).AssertBadRequest()
}

func TestRevokingARefreshTokenEndsItsAccessToken(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")

	client.Post("/oauth/revoke", url.Values{"client_id": {clientID}, "token": {tokens["refresh_token"].(string)}}).AssertOK()
	client.Post("/oauth/revoke", url.Values{"client_id": {clientID}, "token": {"unknown"}}).AssertOK()

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
}

func TestTokensFromAnotherServerAreRefused(t *testing.T) {
	client := newApp(t)
	header := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
	claims := "eyJzdWIiOiIxIiwiZXhwIjo5OTk5OTk5OTk5fQ"

	api(client, "/api/me", header+"."+claims+".c2lnbmF0dXJl").AssertUnauthorized()
	api(client, "/api/token", "not-a-jwt").AssertUnauthorized().AssertHeaderContains("WWW-Authenticate", "invalid_token")
}

func TestUsersSeeAndDisconnectTheirConnectedApps(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")

	client.ActingAs(user).Get("/oauth/connections").AssertOK().
		AssertJSONCount("", 1).
		AssertJSONPath("0.name", "Claude").
		AssertJSONPath("0.scopes", []string{"mcp:use"})

	client.ActingAs(user).WithoutRedirects().Delete("/oauth/connections/" + clientID).AssertStatus(http.StatusSeeOther)

	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
	client.ActingAs(user).Get("/oauth/connections").AssertJSONCount("", 0)
}
