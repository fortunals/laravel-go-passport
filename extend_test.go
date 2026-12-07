package passport_test

import (
	"testing"

	"go.laravel.com/auth"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func TestAnotherPackageConfiguresPassportAfterNew(t *testing.T) {
	pkg := passport.New[User]().Configure(func(cfg *passport.Config) {
		cfg.Scopes = append(cfg.Scopes, passport.Scope{ID: "openid", Description: "Confirm who you are"})
	})
	client := newAppFor(t, pkg)

	client.Get("/.well-known/oauth-authorization-server").AssertOK().
		AssertJSONPath("scopes_supported", []string{"mcp:use", "mcp:read", "mcp:write", "openid"})
}

func TestUsersReturnsWhatFindsTokenUsers(t *testing.T) {
	if _, ok := passport.New[User]().Users().(auth.ModelUsers[User]); !ok {
		t.Error("Users isn't auth.ModelUsers by default")
	}

	users := auth.ModelUsers[User]{Username: "name"}
	if got := passport.New[User]().WithUsers(users).Users(); got != auth.Users[User](users) {
		t.Errorf("Users is %v, want the ones given to WithUsers", got)
	}
}
