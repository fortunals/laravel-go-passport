package passport_test

import (
	"strconv"
	"testing"
	"uuid"

	"go.laravel.com/eventtest"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func TestIssuingAndRevokingTokensDispatchesEvents(t *testing.T) {
	client := newApp(t)
	dispatched := eventtest.New(client)
	user := taylor(t, client)

	clientID, tokens := connect(t, client, user, "mcp:use")

	dispatched.AssertDispatched(func(e passport.AccessTokenCreated) bool {
		return e.UserID != nil && *e.UserID == strconv.FormatInt(user.ID, 10) && e.ClientID.String() == clientID
	})
	dispatched.AssertDispatchedTimes[passport.RefreshTokenCreated](1)
	dispatched.AssertNotDispatched[passport.AccessTokenRevoked]()

	refresh(client, clientID, tokens["refresh_token"].(string)).AssertOK()

	dispatched.AssertDispatchedTimes[passport.AccessTokenCreated](2)
	dispatched.AssertDispatchedTimes[passport.RefreshTokenCreated](2)
	dispatched.AssertDispatchedTimes[passport.AccessTokenRevoked](1)

	if err := passport.Disconnect(client.Context(), user.ID, mustUUID(t, clientID)); err != nil {
		t.Fatal(err)
	}

	dispatched.AssertDispatchedTimes[passport.AccessTokenRevoked](2)
}

func mustUUID(t testing.TB, id string) uuid.UUID {
	t.Helper()
	parsed, err := uuid.Parse(id)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}
