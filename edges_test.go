package passport_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/laraveltest"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func TestTheTokenEndpointRefusesMalformedRequests(t *testing.T) {
	client := newApp(t)
	clientID := register(t, client)
	basic := func(id, secret string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
	}

	for _, tc := range []struct {
		name   string
		header string
		form   url.Values
		status int
		error  string
	}{
		{"no client", "", url.Values{"grant_type": {"client_credentials"}}, http.StatusUnauthorized, "invalid_client"},
		{"unknown client", "", url.Values{"grant_type": {"client_credentials"}, "client_id": {"nope"}}, http.StatusUnauthorized, "invalid_client"},
		{"garbled Basic credentials", "Basic !!!", url.Values{"grant_type": {"client_credentials"}}, http.StatusUnauthorized, "invalid_client"},
		{"no grant type", "", url.Values{"client_id": {clientID}}, http.StatusBadRequest, "invalid_request"},
		{"an unknown grant type", "", url.Values{"client_id": {clientID}, "grant_type": {"password"}}, http.StatusBadRequest, "unsupported_grant_type"},
		{"no code", "", url.Values{"client_id": {clientID}, "grant_type": {"authorization_code"}}, http.StatusBadRequest, "invalid_request"},
		{"an unknown code", "", url.Values{"client_id": {clientID}, "grant_type": {"authorization_code"}, "code": {"nope"}}, http.StatusBadRequest, "invalid_grant"},
		{"no refresh token", "", url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}}, http.StatusBadRequest, "invalid_request"},
		{"an unknown refresh token", "", url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {"nope"}}, http.StatusBadRequest, "invalid_grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := client
			if tc.header != "" {
				request = client.WithHeader("Authorization", tc.header)
			}
			request.Post("/oauth/token", tc.form).AssertStatus(tc.status).AssertJSONPath("error", tc.error)
		})
	}

	// A client that sent Basic credentials is asked for them again.
	client.WithHeader("Authorization", basic("nope", "secret")).
		Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}}).
		AssertUnauthorized().
		AssertHeader("WWW-Authenticate", `Basic realm="oauth"`)
}

func TestACodeNeedsTheRedirectURIAndResourceItWasIssuedFor(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := register(t, client)
	newCode := func() string {
		_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))

		return param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")
	}
	form := func(code string) url.Values {
		return url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {clientID},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
	}

	wrongRedirect := form(newCode())
	wrongRedirect.Set("redirect_uri", "https://claude.ai/elsewhere")
	client.Post("/oauth/token", wrongRedirect).AssertBadRequest().AssertJSONPath("error", "invalid_grant")

	elsewhere := form(newCode())
	elsewhere.Set("resource", "https://elsewhere.example/mcp")
	client.Post("/oauth/token", elsewhere).AssertBadRequest().AssertJSONPath("error", "invalid_target")
}

func TestARefreshTokenExpires(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "mcp:use")

	client.Travel(61 * 24 * time.Hour)

	refresh(client, clientID, tokens["refresh_token"].(string)).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestRevocationNeedsAToken(t *testing.T) {
	client := newApp(t)

	client.Post("/oauth/revoke", url.Values{"client_id": {register(t, client)}}).AssertBadRequest().AssertJSONPath("error", "invalid_request")
	client.Post("/oauth/revoke", url.Values{"client_id": {"nope"}, "token": {"x"}}).AssertUnauthorized().AssertJSONPath("error", "invalid_client")
}

func TestAClientCantRevokeAnotherClientsToken(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "mcp:use")
	other := register(t, client)

	client.Post("/oauth/revoke", url.Values{"client_id": {other}, "token": {tokens["access_token"].(string)}}).AssertOK()

	api(client, "/api/me", tokens["access_token"]).AssertOK()
}

// activeUsers leaves out suspended users, as an application's own auth.Users
// might.
type activeUsers struct{ auth.ModelUsers[User] }

func (u activeUsers) Find(ctx context.Context, id string) (*User, error) {
	user, err := u.ModelUsers.Find(ctx, id)
	if user == nil || err != nil || strings.HasPrefix(user.Email, "suspended") {
		return nil, err
	}

	return user, nil
}

func TestTokensFindTheirUserWithTheApplicationsUsers(t *testing.T) {
	client := newAppFor(t, passport.New[User]().WithUsers(activeUsers{}))
	active := taylor(t, client)
	suspended := createUser(t, client, "suspended@example.com")
	_, activeTokens := connect(t, client, active, "mcp:use")
	_, suspendedTokens := connect(t, client, suspended, "mcp:use")

	api(client, "/api/me", activeTokens["access_token"]).AssertOK()
	api(client, "/api/me", suspendedTokens["access_token"]).AssertUnauthorized()
	api(client, "/api/write", suspendedTokens["access_token"]).AssertUnauthorized()
}

func TestKeysComeFromTheEnvironment(t *testing.T) {
	keys, err := passport.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	private, public, err := keys.PEM()
	if err != nil {
		t.Fatal(err)
	}
	escaped := func(pem string) string { return strings.ReplaceAll(pem, "\n", `\n`) }
	base := t.TempDir()

	// A private key alone, with its line breaks written out as an env file
	// holds them: the public key is derived from it.
	signer := newApp(t, laraveltest.Env(map[string]string{"APP_BASE_PATH": base, "PASSPORT_PRIVATE_KEY": escaped(private)}))
	signer.Get("/.well-known/jwks.json").AssertOK().AssertJSONPath("keys.0.kid", keys.KID())
	_, tokens := connect(t, signer, taylor(t, signer), "mcp:use")
	api(signer, "/api/me", tokens["access_token"]).AssertOK()

	// A public key alone checks tokens, such as on a resource server.
	checker := newApp(t, laraveltest.Env(map[string]string{"APP_BASE_PATH": base, "PASSPORT_PUBLIC_KEY": escaped(public)}))
	checker.Get("/.well-known/jwks.json").AssertOK().AssertJSONPath("keys.0.kid", keys.KID())

	// A public key that isn't the private key's is refused.
	other, err := passport.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPublic, err := other.PEM()
	if err != nil {
		t.Fatal(err)
	}
	mismatched := newApp(t, laraveltest.Env(map[string]string{"APP_BASE_PATH": base, "PASSPORT_PRIVATE_KEY": private, "PASSPORT_PUBLIC_KEY": otherPublic}))
	mismatched.Get("/.well-known/jwks.json").AssertServerError()
}
