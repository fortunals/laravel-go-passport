package passport

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/web"
)

// apiCookie is what the API cookie holds, encrypted with the application's
// key.
type apiCookie struct {
	Sub string `json:"sub"`
	// CSRF is the session's CSRF token, which each API request must repeat in
	// a header, so another site can't use the cookie.
	CSRF   string `json:"csrf"`
	Expiry int64  `json:"expiry"`
}

// CreateFreshAPIToken is web middleware that gives the signed-in user's
// browser an API cookie, laravel_token unless Config.Cookie changes it, so the
// application's own JavaScript can call its API without an access token:
//
//	m.Web.Append(passport.CreateFreshAPIToken{})
//
// [Authenticate] accepts the cookie on requests that also carry the session's
// CSRF token, in an X-CSRF-TOKEN header or the X-XSRF-TOKEN header that Axios
// sends from the XSRF-TOKEN cookie. A request with the cookie acts for its
// user with every scope, as the user would in the application itself. The
// cookie lasts as long as a session.
type CreateFreshAPIToken struct{}

func (CreateFreshAPIToken) Handle(r *web.Request, next web.Next) *web.Response {
	res := next(r)
	if r.Method != http.MethodGet || r.Session() == nil {
		return res
	}
	name := From(r).config.Cookie
	for _, sent := range res.Cookies() {
		if sent.Name == name {
			return res
		}
	}
	settings := config.From(r).Session
	place := func(c *http.Cookie) *http.Cookie {
		c.Path, c.Domain, c.SameSite = "/", settings.Domain, settings.SameSite
		c.Secure = settings.Secure == config.SecureAlways || (settings.Secure == config.SecureAuto && r.IsSecure())

		return c
	}
	// Signed out, such as after logging out: the cookie goes too.
	if !auth.Check(r) {
		if r.CookieValue(name) != "" {
			res.WithCookie(place(cookie.Forget(name)))
		}

		return res
	}

	encrypter, err := crypt.From(r)
	if err != nil {
		return web.Fail(err)
	}
	payload, err := json.Marshal(apiCookie{
		Sub:    auth.ID(r),
		CSRF:   r.Session().Token(),
		Expiry: date.Now(r).Add(settings.Lifetime).Unix(),
	})
	if err != nil {
		return web.Fail(err)
	}
	// Encrypted for this cookie's name, so no other value the application
	// encrypts can pass for one.
	value := cookie.Encrypt(encrypter, name, string(payload))

	return res.WithCookie(place(cookie.New(name, value, settings.Lifetime)))
}

// cookieToken returns the token r's API cookie stands for, when r also carries
// the CSRF token the cookie was made with. Otherwise it returns nil.
func cookieToken(r *web.Request) (*Token, error) {
	server := From(r)
	raw := r.CookieValue(server.config.Cookie)
	if raw == "" {
		return nil, nil
	}
	encrypter, err := crypt.From(r)
	if err != nil {
		return nil, err
	}
	// The value is encrypted for the cookie, and once more by EncryptCookies
	// on routes outside the web group, which don't decrypt cookies.
	var payload apiCookie
	value, decoded := raw, false
	for range 2 {
		var ok bool
		if value, ok = cookie.Decrypt(encrypter, server.config.Cookie, value); !ok {
			return nil, nil
		}
		if json.Unmarshal([]byte(value), &payload) == nil && payload.Sub != "" {
			decoded = true

			break
		}
	}
	if !decoded {
		return nil, nil
	}
	if payload.Expiry <= date.Now(r).Unix() {
		return nil, nil
	}
	if !server.config.IgnoreCSRFToken && !csrfMatches(r, payload.CSRF) {
		return nil, nil
	}
	userID, err := strconv.ParseInt(payload.Sub, 10, 64)
	if err != nil {
		return nil, nil
	}

	return &Token{
		UserID:    &userID,
		Scopes:    []string{AllScopes},
		Transient: true,
		config:    &server.config,
	}, nil
}

// csrfMatches reports whether r carries the CSRF token, as the
// ValidateCSRFToken middleware reads it from headers.
func csrfMatches(r *web.Request, token string) bool {
	sent := r.Header.Get("X-CSRF-TOKEN")
	if sent == "" {
		if xsrf := r.Header.Get("X-XSRF-TOKEN"); xsrf != "" {
			encrypter, err := crypt.From(r)
			if err != nil {
				return false
			}
			// Applications that don't encrypt XSRF-TOKEN send it as it is.
			var ok bool
			if sent, ok = cookie.Decrypt(encrypter, "XSRF-TOKEN", xsrf); !ok {
				sent = xsrf
			}
		}
	}

	return token != "" && subtle.ConstantTimeCompare([]byte(sent), []byte(token)) == 1
}
