package passport_test

import (
	"net/url"
	"testing"

	"go.laravel.com/laraveltest"

	passport "github.com/reusserdesign/laravel-go-passport"
)

const resource = "http://localhost/mcp/app"

func connectTo(t testing.TB, client *laraveltest.Client, user *User, resource string) (string, map[string]any) {
	t.Helper()
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use")+"&resource="+url.QueryEscape(resource))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	return clientID, exchange(client, clientID, code).AssertOK().JSON[map[string]any]()
}

func TestATokenForOneMCPServerWorksOnlyThere(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	_, tokens := connectTo(t, client, user, resource)

	api(client, "/mcp/app", tokens["access_token"]).AssertOK()
	api(client, "/mcp/other", tokens["access_token"]).AssertUnauthorized()
	api(client, "/api/me", tokens["access_token"]).AssertUnauthorized()
}

func TestRefreshedTokensStayBoundToTheirResource(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connectTo(t, client, user, resource)

	client.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {tokens["refresh_token"].(string)},
		"resource":      {"http://localhost/mcp/other"},
	}).AssertBadRequest().AssertJSONPath("error", "invalid_target")

	refreshed := refresh(client, clientID, tokens["refresh_token"].(string)).AssertOK().JSON[map[string]any]()
	api(client, "/mcp/app", refreshed["access_token"]).AssertOK()
	api(client, "/mcp/other", refreshed["access_token"]).AssertUnauthorized()
}

func TestResourcesOnOtherSitesAreRefused(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	uri := authorizeURL(clientID, "mcp:use") + "&resource=" + url.QueryEscape("https://elsewhere.example/mcp")

	if got := param(t, client.ActingAs(user).Get(uri), "error"); got != "invalid_target" {
		t.Errorf("the error is %q, want invalid_target", got)
	}
}

func TestReadOnlyGrantsCallReadOnlyToolsOnly(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "mcp:read")

	api(client, "/mcp/tools/show-report", tokens["access_token"]).AssertOK()
	api(client, "/mcp/tools/update-report", tokens["access_token"]).AssertForbidden().AssertSee("mcp:write")

	_, full := connect(t, client, user, "mcp:use")
	api(client, "/mcp/tools/update-report", full["access_token"]).AssertOK()
}

func TestToolsWithoutARequestAreAllowed(t *testing.T) {
	if err := passport.AuthorizeTool(nil, "update-report", false); err != nil {
		t.Errorf("a tool call over stdio was refused: %v", err)
	}
}

func TestProtectedResourceMetadataNamesThisServer(t *testing.T) {
	client := newApp(t)

	metadata := passport.From(client.Context()).ProtectedResourceMetadata(resource)
	if servers := metadata["authorization_servers"].([]string); len(servers) != 1 || servers[0] != "http://localhost" {
		t.Errorf("the authorization servers are %v, want this server", servers)
	}
}
