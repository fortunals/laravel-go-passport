package passport

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

const (
	maxRedirectURIs      = 10
	maxRedirectURILength = 1024
	maxURILength         = 2048
)

type registration struct {
	ClientName   *string  `json:"client_name"`
	Name         *string  `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	LogoURI      *string  `json:"logo_uri"`
	ClientURI    *string  `json:"client_uri"`
}

// registerClient answers POST /oauth/register: dynamic client registration
// (RFC 7591), which MCP clients such as Claude use to connect without a client
// ID set up ahead of time.
//
// Anyone may register, so the redirect URIs are what keep codes from going to
// another site. Registered clients are public, so PKCE binds each code to the
// client that started the flow, and they always show the consent screen.
func registerClient(r *web.Request) *web.Response {
	input, err := r.Bind[registration]()
	if err != nil {
		return registrationError("invalid_client_metadata", "The client metadata isn't valid JSON of the right shape.")
	}
	settings := From(r).config

	if len(input.RedirectURIs) == 0 || len(input.RedirectURIs) > maxRedirectURIs {
		return registrationError("invalid_redirect_uri", "Register between 1 and 10 redirect URIs.")
	}
	for _, uri := range input.RedirectURIs {
		if problem := checkRedirectURI(uri, &settings.Registration); problem != "" {
			return registrationError("invalid_redirect_uri", uri+" "+problem)
		}
	}

	name := ""
	for _, given := range []*string{input.ClientName, input.Name} {
		if given != nil && name == "" {
			name = strings.TrimSpace(*given)
		}
	}
	if utf8.RuneCountInString(name) > 255 {
		return registrationError("invalid_client_metadata", "The client name is longer than 255 characters.")
	}
	if name == "" {
		name = "MCP Client"
		if parsed, err := url.Parse(input.RedirectURIs[0]); err == nil && parsed.Hostname() != "" {
			name = parsed.Hostname()
		}
	}
	for _, uri := range []*string{input.LogoURI, input.ClientURI} {
		if uri != nil && !webURL(*uri) {
			return registrationError("invalid_client_metadata", "Logo and client URIs must be http or https URLs.")
		}
	}

	client := Client{
		Name:         name,
		RedirectURIs: db.NewJSON(input.RedirectURIs),
		GrantTypes:   db.NewJSON([]string{"authorization_code", "refresh_token"}),
		Registered:   true,
		LogoURI:      input.LogoURI,
		ClientURI:    input.ClientURI,
	}
	if err := model.Create(r, &client); err != nil {
		return web.Fail(err)
	}

	body := map[string]any{
		"client_id":                  client.ID.String(),
		"client_id_issued_at":        client.CreatedAt.Unix(),
		"client_name":                client.Name,
		"redirect_uris":              client.RedirectURIs.V,
		"grant_types":                client.GrantTypes.V,
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	if scopes := From(r).scopeIDs(); len(scopes) > 0 {
		body["scope"] = strings.Join(scopes, " ")
	}
	if client.LogoURI != nil {
		body["logo_uri"] = *client.LogoURI
	}
	if client.ClientURI != nil {
		body["client_uri"] = *client.ClientURI
	}

	return web.JSON(body).WithStatus(http.StatusCreated)
}

func registrationError(code, description string) *web.Response {
	return web.JSON(map[string]string{"error": code, "error_description": description}).WithStatus(http.StatusBadRequest)
}

func webURL(uri string) bool {
	parsed, err := url.Parse(uri)

	return len(uri) <= maxURILength && err == nil && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https")
}

// checkRedirectURI returns why uri can't be registered, or "" when it can.
func checkRedirectURI(uri string, settings *RegistrationConfig) string {
	if len(uri) > maxRedirectURILength {
		return "is longer than 1,024 characters."
	}
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme == "" {
		return "is not a valid URL."
	}
	if parsed.User != nil {
		return "must not contain credentials."
	}
	if strings.Contains(uri, "#") {
		return "must not contain a fragment."
	}

	if !isWeb(parsed) {
		if slices.Contains(settings.CustomSchemes, parsed.Scheme) && parsed.Host != "" {
			return ""
		}

		return "uses a scheme that isn't allowed."
	}
	if parsed.Host == "" {
		return "is not a valid URL."
	}

	domains := settings.RedirectDomains
	if slices.Contains(domains, "*") {
		return ""
	}
	if isLoopback(parsed) && slices.ContainsFunc(domains, func(domain string) bool {
		allowed, err := url.Parse(domain)

		return err == nil && isLoopback(allowed) && allowed.Hostname() == parsed.Hostname()
	}) {
		return ""
	}
	// A trailing slash keeps https://claude.ai from also allowing
	// https://claude.ai.evil.com.
	if slices.ContainsFunc(domains, func(domain string) bool {
		return strings.HasPrefix(uri, strings.TrimRight(domain, "/")+"/")
	}) {
		return ""
	}

	return "is not on a permitted redirect domain."
}

func isWeb(u *url.URL) bool {
	return u.Scheme == "http" || u.Scheme == "https"
}

func isLoopback(u *url.URL) bool {
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return u.Scheme == "http"
	}

	return false
}
