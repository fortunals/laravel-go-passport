package passport_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/webtest"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// deviceClient creates a public device client, returning its ID.
func deviceClient(t testing.TB, client *laraveltest.Client) string {
	t.Helper()
	client.Command("passport:client --device --public --name=TV").AssertSuccessful()
	created, err := model.Query[passport.Client]().WhereEq("name", "TV").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return created.ID.String()
}

// startDevice asks for a device code, returning the device code and the user
// code.
func startDevice(t testing.TB, client *laraveltest.Client, clientID, scope string) (string, string) {
	t.Helper()
	res := client.Post("/oauth/device/code", url.Values{"client_id": {clientID}, "scope": {scope}}).AssertOK().
		AssertHeader("Cache-Control", "no-store").
		AssertJSONPath("verification_uri", "http://localhost/oauth/device").
		AssertJSONPath("expires_in", 600).
		AssertJSONPath("interval", 5)
	body := res.JSON[map[string]any]()

	return body["device_code"].(string), body["user_code"].(string)
}

func poll(client *laraveltest.Client, clientID, deviceCode string) *webtest.Response {
	return client.Post("/oauth/token", url.Values{
		"grant_type":  {passport.GrantDeviceCode},
		"client_id":   {clientID},
		"device_code": {deviceCode},
	})
}

func deviceConsent(t testing.TB, client *laraveltest.Client, user *User, userCode string) string {
	t.Helper()
	res := client.ActingAs(user).WithHeader("X-Inertia", "true").
		Get("/oauth/device/authorize?user_code="+url.QueryEscape(userCode)).AssertOK().
		AssertInertia("oauth/authorize").
		AssertProp("device", true).
		AssertProp("client.name", "TV")

	return res.Prop[string]("authToken")
}

func TestADeviceGetsTokensOnceItsUserApproves(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := deviceClient(t, client)
	deviceCode, userCode := startDevice(t, client, clientID, "mcp:read")
	if len(userCode) != 9 || userCode[4] != '-' {
		t.Errorf("the user code is %q, want two halves of four", userCode)
	}

	poll(client, clientID, deviceCode).AssertBadRequest().AssertJSONPath("error", "authorization_pending")
	poll(client, clientID, deviceCode).AssertBadRequest().AssertJSONPath("error", "slow_down")
	client.Travel(6 * time.Second)
	poll(client, clientID, deviceCode).AssertBadRequest().AssertJSONPath("error", "authorization_pending")

	client.ActingAs(user).WithHeader("X-Inertia", "true").Get("/oauth/device").AssertOK().AssertInertia("oauth/device")
	// The user may type the code in lower case and without its dash.
	typed := strings.ToLower(strings.ReplaceAll(userCode, "-", " "))
	authToken := deviceConsent(t, client, user, typed)
	client.ActingAs(user).WithHeader("X-Inertia", "true").
		Post("/oauth/device/authorize", url.Values{"auth_token": {authToken}}).
		AssertOK().AssertInertia("oauth/device").AssertProp("status", "approved")

	client.Travel(6 * time.Second)
	tokens := poll(client, clientID, deviceCode).AssertOK().
		AssertJSONPath("scope", "mcp:read").
		JSON[map[string]any]()
	if tokens["refresh_token"] == nil {
		t.Error("the device got no refresh token")
	}
	api(client, "/api/me", tokens["access_token"]).AssertOK().AssertJSONPath("email", "taylor@example.com")

	poll(client, clientID, deviceCode).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestADeniedDeviceHearsSo(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := deviceClient(t, client)
	deviceCode, userCode := startDevice(t, client, clientID, "mcp:read")

	authToken := deviceConsent(t, client, user, userCode)
	client.ActingAs(user).WithHeader("X-Inertia", "true").
		Post("/oauth/device/authorize/deny", url.Values{"auth_token": {authToken}}).
		AssertOK().AssertProp("status", "denied")

	poll(client, clientID, deviceCode).AssertBadRequest().AssertJSONPath("error", "access_denied")
}

func TestADeviceCodeExpires(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := deviceClient(t, client)
	deviceCode, userCode := startDevice(t, client, clientID, "mcp:read")

	client.Travel(11 * time.Minute)

	poll(client, clientID, deviceCode).AssertBadRequest().AssertJSONPath("error", "expired_token")
	client.ActingAs(user).WithHeader("X-Inertia", "true").
		Get("/oauth/device/authorize?user_code=" + userCode).
		AssertStatus(http.StatusUnprocessableEntity).
		AssertInertia("oauth/device")
}

func TestAWrongUserCodeShowsAnError(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)

	res := client.ActingAs(user).WithHeader("X-Inertia", "true").
		Get("/oauth/device/authorize?user_code=BBBB-BBBB").
		AssertStatus(http.StatusUnprocessableEntity).
		AssertInertia("oauth/device").
		AssertProp("userCode", "BBBB-BBBB")
	if res.Prop[string]("error") == "" {
		t.Error("the page names no error")
	}
}

func TestConsentTokensWorkOnlyForTheirOwnFlow(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	clientID := deviceClient(t, client)
	_, userCode := startDevice(t, client, clientID, "mcp:read")
	deviceToken := deviceConsent(t, client, user, userCode)
	_, redirectToken := consent(t, client, user, authorizeURL(register(t, client), "mcp:use"))

	inertia := client.ActingAs(user).WithHeader("X-Inertia", "true")
	inertia.Post("/oauth/authorize", url.Values{"auth_token": {deviceToken}}).AssertConflict().AssertInertia("oauth/authorize-expired")
	inertia.Post("/oauth/device/authorize", url.Values{"auth_token": {redirectToken}}).AssertConflict().AssertInertia("oauth/authorize-expired")
}

func TestOnlyDeviceClientsGetDeviceCodes(t *testing.T) {
	client := newApp(t)

	client.Post("/oauth/device/code", url.Values{"client_id": {register(t, client)}}).
		AssertBadRequest().
		AssertJSONPath("error", "unauthorized_client")

	clientID := deviceClient(t, client)
	client.Post("/oauth/device/code", url.Values{"client_id": {clientID}, "scope": {"orders"}}).
		AssertBadRequest().
		AssertJSONPath("error", "invalid_scope")
}

func TestDiscoveryNamesTheDeviceEndpoint(t *testing.T) {
	newApp(t).Get("/.well-known/oauth-authorization-server").AssertOK().
		AssertJSONPath("device_authorization_endpoint", "http://localhost/oauth/device/code")
}
