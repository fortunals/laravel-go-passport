package passport_test

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"go.laravel.com/laraveltest"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func personalClient(t testing.TB, client *laraveltest.Client) {
	t.Helper()
	client.Command("passport:client --personal").AssertSuccessful().AssertOutputMissing("Client secret")
}

func TestPersonalAccessTokensNeedAPersonalAccessClient(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)

	_, err := passport.CreateToken(client.Context(), user.ID, "Script")
	if !errors.Is(err, passport.ErrNoPersonalAccessClient) {
		t.Fatalf("CreateToken returned %v, want ErrNoPersonalAccessClient", err)
	}
}

func TestATextUserIDIsRefusedUnlessTheTablesKeepText(t *testing.T) {
	client := newApp(t)
	personalClient(t, client)
	ctx := client.Context()
	const userID = "01a251f8-dfb2-792f-a819-61082da0b691"
	wantTextUserIDsError := func(operation string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "TextUserIDs") {
			t.Errorf("%s returned %v, want an error naming Config.TextUserIDs", operation, err)
		}
	}

	_, err := passport.CreateToken(ctx, userID, "Script")
	wantTextUserIDsError("CreateToken", err)
	_, err = passport.Tokens(ctx, userID)
	wantTextUserIDsError("Tokens", err)
	_, err = passport.RevokeToken(ctx, userID, "token")
	wantTextUserIDsError("RevokeToken", err)
	_, err = passport.Connections(ctx, userID)
	wantTextUserIDsError("Connections", err)
	wantTextUserIDsError("Disconnect", passport.Disconnect(ctx, userID, uuid.New()))
	client.Command("passport:client --device --public --name=TV --user=" + userID).
		AssertFailed().AssertErrorOutputContains("TextUserIDs")
}

func TestAPersonalAccessTokenActsForItsUserWithItsScopes(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	personalClient(t, client)

	token, err := passport.CreateToken(client.Context(), user.ID, "Script", "mcp:read")
	if err != nil {
		t.Fatal(err)
	}
	if token.Token.Name == nil || *token.Token.Name != "Script" {
		t.Errorf("the token's name is %v, want Script", token.Token.Name)
	}

	api(client, "/api/me", token.PlainText).AssertOK().AssertJSONPath("email", "taylor@example.com")
	api(client, "/api/write", token.PlainText).AssertForbidden()
}

func TestTheAllScopesScopeGrantsEveryScope(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	personalClient(t, client)

	token, err := passport.CreateToken(client.Context(), user.ID, "Everything", passport.AllScopes)
	if err != nil {
		t.Fatal(err)
	}

	api(client, "/api/write", token.PlainText).AssertOK().AssertJSONPath("can_write", true)
}

func TestPersonalAccessTokensTakeOnlyRegisteredScopes(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	personalClient(t, client)

	if _, err := passport.CreateToken(client.Context(), user.ID, "Script", "orders"); err == nil {
		t.Fatal("CreateToken made a token with a scope that doesn't exist")
	}
}

func TestPersonalAccessTokensExpire(t *testing.T) {
	client := newAppWith(t, func(cfg *passport.Config) { cfg.PersonalAccessTokenLifetime = 24 * time.Hour })
	user := taylor(t, client)
	personalClient(t, client)
	token, err := passport.CreateToken(client.Context(), user.ID, "Script", "mcp:read")
	if err != nil {
		t.Fatal(err)
	}

	client.Travel(25 * time.Hour)

	api(client, "/api/me", token.PlainText).AssertUnauthorized()
}

func TestUsersListAndRevokeTheirOwnPersonalAccessTokens(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	other := createUser(t, client, "abigail@example.com")
	personalClient(t, client)
	ctx := client.Context()
	token, err := passport.CreateToken(ctx, user.ID, "Script", "mcp:read")
	if err != nil {
		t.Fatal(err)
	}
	connect(t, client, user, "mcp:use")

	tokens, err := passport.Tokens(ctx, user.ID)
	if err != nil || len(tokens) != 1 || tokens[0].ID != token.Token.ID {
		t.Fatalf("Tokens returned %v, %v, want only the personal access token", tokens, err)
	}
	connections, err := passport.Connections(ctx, user.ID)
	if err != nil || len(connections) != 1 || connections[0].Name != "Claude" {
		t.Fatalf("Connections returned %v, %v, want only Claude", connections, err)
	}

	if revoked, err := passport.RevokeToken(ctx, other.ID, token.Token.ID); revoked || err != nil {
		t.Fatalf("another user revoked the token: %v, %v", revoked, err)
	}
	if revoked, err := passport.RevokeToken(ctx, user.ID, token.Token.ID); !revoked || err != nil {
		t.Fatalf("RevokeToken returned %v, %v, want the token revoked", revoked, err)
	}

	api(client, "/api/me", token.PlainText).AssertUnauthorized()
	if tokens, _ := passport.Tokens(ctx, user.ID); len(tokens) != 0 {
		t.Errorf("Tokens still lists %d tokens", len(tokens))
	}
}

func TestThePersonalAccessClientGetsNoTokensFromTheTokenEndpoint(t *testing.T) {
	client := newApp(t)
	personalClient(t, client)
	personal, err := passport.PersonalAccessClient(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	for _, grant := range []string{"client_credentials", "authorization_code", "refresh_token"} {
		client.Post("/oauth/token", url.Values{"grant_type": {grant}, "client_id": {personal.ID.String()}}).
			AssertBadRequest().
			AssertJSONPath("error", "unauthorized_client")
	}
}
