package passport_test

import (
	"testing"

	"github.com/reusserdesign/laravel-go-passport/passporttest"
)

func TestTestsActAsAUserWithScopes(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)

	reader := passporttest.ActingAs(t, client.NewBrowser(), user, "mcp:read")
	reader.Get("/api/me").AssertOK().AssertJSONPath("email", "taylor@example.com")
	reader.WithHeader("Accept", "application/json").Get("/api/write").AssertForbidden()

	passporttest.ActingAs(t, client.NewBrowser(), user, "mcp:write").Get("/api/write").AssertOK()
}

func TestTestsActAsAClient(t *testing.T) {
	client := newApp(t)

	service := passporttest.ActingAsClient(t, client.NewBrowser(), nil, "mcp:read")
	service.Get("/api/service").AssertOK()
	service.WithHeader("Accept", "application/json").Get("/api/me").AssertUnauthorized()
}
