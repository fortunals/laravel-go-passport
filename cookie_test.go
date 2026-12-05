package passport_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"go.laravel.com/cookie"
)

func TestTheAPICookieLetsTheApplicationsJavaScriptCallItsAPI(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)

	home := client.ActingAs(user).Get("/home").AssertOK()
	if !strings.Contains(strings.Join(home.Header.Values("Set-Cookie"), "\n"), "laravel_token=") {
		t.Fatalf("the page set no API cookie: %v", home.Header.Values("Set-Cookie"))
	}
	csrf := home.Request.Session().Token()

	client.WithHeader("Accept", "application/json").Get("/api/me").AssertUnauthorized()
	client.WithHeader("Accept", "application/json").WithHeader("X-CSRF-TOKEN", "wrong").Get("/api/me").AssertUnauthorized()
	client.WithHeader("X-CSRF-TOKEN", csrf).Get("/api/me").AssertOK().AssertJSONPath("email", "taylor@example.com")
	client.WithHeader("X-CSRF-TOKEN", csrf).Get("/api/write").AssertOK().AssertJSONPath("can_write", true)

	client.Travel(3 * time.Hour)
	client.WithHeader("Accept", "application/json").WithHeader("X-CSRF-TOKEN", csrf).Get("/api/me").AssertUnauthorized()
}

func TestGuestsGetNoAPICookie(t *testing.T) {
	client := newApp(t)

	home := client.Get("/home").AssertOK()
	if strings.Contains(strings.Join(home.Header.Values("Set-Cookie"), "\n"), "laravel_token=") {
		t.Error("a guest got an API cookie")
	}
}

func TestTheAPICookieTakesTheXSRFHeaderAxiosSends(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	home := client.ActingAs(user).Get("/home").AssertOK()

	xsrf := ""
	for _, sent := range (&http.Response{Header: home.Header}).Cookies() {
		if sent.Name == "XSRF-TOKEN" {
			xsrf = cookie.Unescape(sent.Value)
		}
	}
	if xsrf == "" {
		t.Fatal("the page set no XSRF-TOKEN cookie")
	}

	client.WithHeader("X-XSRF-TOKEN", xsrf).Get("/api/me").AssertOK().AssertJSONPath("email", "taylor@example.com")
}

func TestSigningOutForgetsTheAPICookie(t *testing.T) {
	client := newApp(t)
	user := taylor(t, client)
	client.ActingAs(user).Get("/home").AssertOK()

	home := client.Get("/home").AssertOK()

	forgotten := false
	for _, sent := range (&http.Response{Header: home.Header}).Cookies() {
		if sent.Name == "laravel_token" && sent.MaxAge < 0 {
			forgotten = true
		}
	}
	if !forgotten {
		t.Errorf("a signed-out page didn't forget the API cookie: %v", home.Header.Values("Set-Cookie"))
	}
}
