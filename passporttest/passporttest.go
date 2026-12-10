// Package passporttest helps an application's tests call routes guarded by
// Passport, as Laravel Passport's Passport::actingAs and actingAsClient do,
// without walking an OAuth flow:
//
//	func TestOrders(t *testing.T) {
//		client := laraveltest.New(t, bootstrap.Options())
//		user := factory.Create[models.User](client)
//
//		passporttest.ActingAs(t, client, user, "orders").Get("/api/orders").AssertOK()
//	}
package passporttest

import (
	"strconv"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// clientName names the client that ActingAs's tokens belong to.
const clientName = "passporttest"

// ActingAs returns a copy of c that sends an access token acting for user,
// with scopes, on every request.
func ActingAs[U auth.Authenticatable](t testing.TB, c *laraveltest.Client, user *U, scopes ...string) *laraveltest.Client {
	t.Helper()
	ctx := c.Context()
	key := auth.ID(auth.WithUser(ctx, user))
	userID, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		t.Fatalf("passporttest: the user's ID %q isn't an integer, which Passport needs", key)
	}
	client, err := testClient(c)
	if err != nil {
		t.Fatal(err)
	}
	token, err := passport.IssueToken(ctx, client, &userID, scopes...)
	if err != nil {
		t.Fatal(err)
	}

	return c.WithToken(token)
}

// ActingAsClient returns a copy of c that sends an access token client holds
// for itself, as from the client credentials grant, with scopes, on every
// request. Without a client, it uses one made for the test.
func ActingAsClient(t testing.TB, c *laraveltest.Client, client *passport.Client, scopes ...string) *laraveltest.Client {
	t.Helper()
	if client == nil {
		var err error
		if client, err = testClient(c); err != nil {
			t.Fatal(err)
		}
	}
	token, err := passport.IssueToken(c.Context(), client, nil, scopes...)
	if err != nil {
		t.Fatal(err)
	}

	return c.WithToken(token)
}

// testClient returns the client made for tests, creating it the first time.
// It has no grant types, so it gets no tokens from any endpoint.
func testClient(c *laraveltest.Client) (*passport.Client, error) {
	ctx := c.Context()
	found, err := model.Query[passport.Client]().WhereEq("name", clientName).First(ctx)
	if err == nil {
		return &found, nil
	}
	if !db.IsNotFound(err) {
		return nil, err
	}
	client := passport.Client{
		Name:         clientName,
		RedirectURIs: db.NewJSON([]string{}),
		GrantTypes:   db.NewJSON([]string{}),
	}

	return &client, model.Create(ctx, &client)
}
