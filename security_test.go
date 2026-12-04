package passport_test

import (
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
