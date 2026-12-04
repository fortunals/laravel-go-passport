package passport

import (
	"crypto/subtle"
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
	if r.Method != http.MethodGet || !auth.Check(r) || r.Session() == nil {
		return res
	}
	server := From(r)
	name := server.config.Cookie
	for _, sent := range res.Cookies() {
		if sent.Name == name {
			return res
		}
	}

	settings := config.From(r).Session
	value, err := crypt.Encrypt(r, apiCookie{
		Sub:    auth.ID(r),
		CSRF:   r.Session().Token(),
		Expiry: date.Now(r).Add(settings.Lifetime).Unix(),
	})
	if err != nil {
		return web.Fail(err)
	}
	fresh := cookie.New(name, value, settings.Lifetime)
	fresh.Path, fresh.Domain, fresh.SameSite = "/", settings.Domain, settings.SameSite
	fresh.Secure = settings.Secure == config.SecureAlways || (settings.Secure == config.SecureAuto && r.IsSecure())

	return res.WithCookie(fresh)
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
	payload, err := encrypter.Decrypt[apiCookie](raw)
	if err != nil {
		// Routes outside the web group don't decrypt cookies, so the value
		// still has EncryptCookies' layer around it.
		inner, ok := cookie.Decrypt(encrypter, server.config.Cookie, raw)
		if !ok {
			return nil, nil
		}
		if payload, err = encrypter.Decrypt[apiCookie](inner); err != nil {
			return nil, nil
		}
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
			sent, _ = cookie.Decrypt(encrypter, "XSRF-TOKEN", xsrf)
		}
	}

	return token != "" && subtle.ConstantTimeCompare([]byte(sent), []byte(token)) == 1
}
