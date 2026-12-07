package passport

import (
	"cmp"
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/inertia"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Each consent screen keeps its own pending request in the session, keyed by
// its authToken, so a retry or a second tab doesn't make an open screen stale.
const (
	pendingKey = "passport.authorizations"
	// maxPending is how many consent screens a session keeps open at once,
	// few enough for a cookie session.
	maxPending = 5
	// pendingLifetime is how long a consent screen stays valid, in seconds.
	pendingLifetime = 3600
)

// pending is an authorization request the user is looking at.
type pending struct {
	Token    string `json:"token"`
	UserID   int64  `json:"user_id"`
	ClientID string `json:"client_id"`
	// RedirectURI is the request's, or the client's only one.
	RedirectURI string `json:"redirect_uri"`
	// ExplicitRedirect is set when the request named its redirect URI, which
	// the token request must then repeat.
	ExplicitRedirect    bool     `json:"explicit_redirect"`
	Scopes              []string `json:"scopes"`
	State               *string  `json:"state"`
	CodeChallenge       *string  `json:"code_challenge"`
	CodeChallengeMethod *string  `json:"code_challenge_method"`
	Resource            *string  `json:"resource"`
	// DeviceCodeID is the device code a device flow's consent screen approves.
	DeviceCodeID string `json:"device_code_id,omitempty"`
	// Parameters are the request's parameters that Hooks.Parameters names.
	Parameters map[string]string `json:"parameters,omitempty"`
	CreatedAt  int64             `json:"created_at"`

	// errorPage shows errors found before the user answers as a page rather
	// than sending them to the redirect URI, which anyone could have
	// registered when any redirect domain is allowed.
	errorPage bool
}

// rejection is why an authorization request can't go on. Without a redirect
// URI, the client or its redirect URI isn't known, so the error is a page;
// otherwise it goes back to the client.
type rejection struct {
	page        string
	redirectURI string
	state       *string
	code        string
	description string
}

func (rej *rejection) response() *web.Response {
	if rej.page != "" {
		return web.Abortf(http.StatusBadRequest, "%s", rej.page)
	}

	return inertia.Location(withQuery(rej.redirectURI, "error", rej.code, "error_description", rej.description, "state", deref(rej.state)))
}

// promptNone answers a guest's authorization request that asked not to be
// prompted (prompt=none) with login_required, rather than the login page that
// auth.Authenticate sends other guests to.
type promptNone struct{}

func (promptNone) Handle(r *web.Request, next web.Next) *web.Response {
	if !slices.Contains(strings.Fields(r.URL.Query().Get("prompt")), "none") || auth.Check(r) {
		return next(r)
	}
	request, _, rej, err := From(r).validate(r, r.URL.Query())
	if err != nil {
		return web.Fail(err)
	}
	if rej == nil {
		rej = request.reject("login_required", "The user isn't signed in.")
	}

	return rej.response()
}

// showAuthorization answers GET /oauth/authorize: a client asks the signed-in
// user for access, on the consent screen.
func (p *Passport[U]) showAuthorization(r *web.Request) *web.Response {
	server := From(r)
	query := r.URL.Query()
	request, client, rej, err := server.validate(r, query)
	if err != nil {
		return web.Fail(err)
	}
	if rej != nil {
		return rej.response()
	}
	if !mayConnect(r, r.User[U](), client) {
		return web.Abortf(http.StatusForbidden, "You can't connect this application.")
	}
	if request.UserID, err = currentUserID(r); err != nil {
		return web.Fail(err)
	}

	prompt := strings.Fields(query.Get("prompt"))
	if !slices.Contains(prompt, "consent") {
		skip := client.SkipsAuthorization()
		if !skip && !client.Registered && client.Identifiable() {
			if skip, err = grantedBefore(r, request, client); err != nil {
				return web.Fail(err)
			}
		}
		if skip {
			return approvePending(r, client, request, request.Scopes)
		}
	}
	if slices.Contains(prompt, "none") {
		return request.reject("consent_required", "The user hasn't approved this client.").response()
	}

	remember(r, request)

	return consentScreen(r, client, request, inertia.Props{
		"approveUrl": urls.To(r, "/oauth/authorize"),
		"denyUrl":    urls.To(r, "/oauth/authorize/deny"),
	})
}

// consentScreen renders the oauth/authorize page for a pending request, with
// props added to the ones every consent screen has.
func consentScreen(r *web.Request, client *Client, request *pending, props inertia.Props) *web.Response {
	server := From(r)
	all := inertia.Props{
		"client": map[string]any{
			"id":           client.ID.String(),
			"name":         client.Name,
			"logoUri":      client.LogoURI,
			"clientUri":    client.ClientURI,
			"registered":   client.Registered,
			"redirectHost": redirectHost(request.RedirectURI),
		},
		"scopes":         server.describe(request.Scopes),
		"includedScopes": server.describe(server.config.Expand(request.Scopes)),
		"authToken":      request.Token,
		"csrfToken":      r.Session().Token(),
	}
	for key, value := range props {
		all[key] = value
	}

	return inertia.Render("oauth/authorize", all)
}

type decision struct {
	AuthToken string `json:"auth_token"`
	// Scope holds narrower scopes than the client asked for, separated by
	// spaces, such as mcp:read when the user approves read-only access.
	Scope string `json:"scope"`
}

// approve answers POST /oauth/authorize: the user approves. The consent
// screen posts a native form, not an Inertia visit, since the answer is a
// redirect to the client's site.
func (p *Passport[U]) approve(r *web.Request) *web.Response {
	input, _ := r.Bind[decision]()
	request, err := take(r, input.AuthToken, false)
	if err != nil {
		return web.Fail(err)
	}
	if request == nil {
		return expired()
	}
	client, err := FindClient(r, request.ClientID)
	if err != nil {
		return web.Fail(err)
	}
	if client == nil {
		return expired()
	}
	if !mayConnect(r, r.User[U](), client) {
		return web.Abortf(http.StatusForbidden, "You can't connect this application.")
	}

	scopes, ok := From(r).chosenScopes(request.Scopes, input.Scope)
	if !ok {
		return web.Abortf(http.StatusBadRequest, "Only scopes the client asked for can be approved.")
	}

	return approvePending(r, client, request, scopes)
}

// chosenScopes returns the scopes the user approved: those the client asked
// for, or narrower ones the consent screen posted as scope. It reports false
// when the user chose a scope the client didn't ask for.
func (s *Server) chosenScopes(asked []string, chosen string) ([]string, bool) {
	narrower := strings.Fields(chosen)
	if len(narrower) == 0 {
		return asked, true
	}
	allowed := s.config.Expand(asked)

	return narrower, !slices.ContainsFunc(narrower, func(scope string) bool { return !slices.Contains(allowed, scope) })
}

// deny answers POST /oauth/authorize/deny and DELETE /oauth/authorize: the
// user denies, and the client hears so.
func (p *Passport[U]) deny(r *web.Request) *web.Response {
	input, _ := r.Bind[decision]()
	request, err := take(r, input.AuthToken, false)
	if err != nil {
		return web.Fail(err)
	}
	if request == nil {
		return expired()
	}

	return request.reject("access_denied", "The user denied the request.").response()
}

// expired is the page for a consent screen that went stale, such as after its
// session ended.
func expired() *web.Response {
	return inertia.Render("oauth/authorize-expired").WithStatus(http.StatusConflict)
}

func approvePending(r *web.Request, client *Client, request *pending, scopes []string) *web.Response {
	code := secret()
	record := AuthCode{
		ID:                  sha256Hex(code),
		UserID:              request.UserID,
		ClientID:            client.ID,
		Scopes:              db.NewJSON(nonNil(scopes)),
		CodeChallenge:       request.CodeChallenge,
		CodeChallengeMethod: request.CodeChallengeMethod,
		Resource:            request.Resource,
		ExpiresAt:           date.Now(r).Add(From(r).config.AuthCodeLifetime),
	}
	if request.ExplicitRedirect {
		record.RedirectURI = &request.RedirectURI
	}
	if err := model.Create(r, &record); err != nil {
		return web.Fail(err)
	}
	if hook := From(r).config.Hooks.Approved; hook != nil {
		approval := Approval{
			GrantType:  "authorization_code",
			CodeID:     record.ID,
			Client:     client,
			UserID:     record.UserID,
			Scopes:     record.Scopes.V,
			Parameters: request.Parameters,
		}
		if err := hook(r, approval); err != nil {
			return web.Fail(err)
		}
	}

	return inertia.Location(withQuery(request.RedirectURI, "code", code, "state", deref(request.State)))
}

// grantedBefore reports whether the user already granted client every scope
// it asks for, with a token still live.
func grantedBefore(ctx context.Context, request *pending, client *Client) (bool, error) {
	tokens, err := model.Query[AccessToken]().
		WhereEq("user_id", request.UserID).
		WhereEq("client_id", client.ID).
		WhereEq("revoked", false).
		WhereGt("expires_at", date.Now(ctx)).
		Get(ctx)
	if err != nil || len(tokens) == 0 {
		return false, err
	}
	var granted []string
	for _, token := range tokens {
		granted = append(granted, token.Scopes.V...)
	}
	granted = From(ctx).config.Expand(granted)

	return !slices.ContainsFunc(request.Scopes, func(scope string) bool { return !slices.Contains(granted, scope) }), nil
}

// validate checks an authorization request's query, returning the pending
// request and its client, or why it can't go on.
func (s *Server) validate(ctx context.Context, query url.Values) (*pending, *Client, *rejection, error) {
	clientID := query.Get("client_id")
	if clientID == "" {
		return nil, nil, &rejection{page: "The request names no client."}, nil
	}
	client, err := FindClient(ctx, clientID)
	if err != nil {
		return nil, nil, nil, err
	}
	if client == nil || !client.HasGrantType("authorization_code") {
		return nil, nil, &rejection{page: "The client is unknown, or may not ask users for access."}, nil
	}

	request := &pending{
		Token:     str.Random(40),
		ClientID:  client.ID.String(),
		State:     optional(query.Get("state")),
		CreatedAt: date.Now(ctx).Unix(),
		errorPage: client.Registered && slices.Contains(s.config.Registration.RedirectDomains, "*"),
	}
	switch requested := query.Get("redirect_uri"); {
	case requested != "":
		if !slices.ContainsFunc(client.RedirectURIs.V, func(registered string) bool { return redirectMatches(registered, requested) }) {
			return nil, nil, &rejection{page: "The redirect URI isn't one the client registered."}, nil
		}
		request.RedirectURI, request.ExplicitRedirect = requested, true
	case len(client.RedirectURIs.V) == 1:
		request.RedirectURI = client.RedirectURIs.V[0]
	default:
		return nil, nil, &rejection{page: "The request must name one of the client's redirect URIs."}, nil
	}

	if query.Get("response_type") != "code" {
		return nil, nil, request.reject("unsupported_response_type", "Only the `code` response type is supported."), nil
	}

	for _, scope := range strings.Fields(query.Get("scope")) {
		if _, ok := s.config.Scope(scope); !ok {
			return nil, nil, request.reject("invalid_scope", "The request asks for a scope that doesn't exist."), nil
		}
		if !slices.Contains(request.Scopes, scope) {
			request.Scopes = append(request.Scopes, scope)
		}
	}
	if len(request.Scopes) == 0 {
		request.Scopes = slices.Clone(s.config.DefaultScopes)
	}

	for _, name := range s.config.Hooks.Parameters {
		if value := query.Get(name); value != "" {
			if request.Parameters == nil {
				request.Parameters = map[string]string{}
			}
			request.Parameters[name] = value
		}
	}

	if resource := query.Get("resource"); resource != "" {
		valid, ok := s.validResource(resource)
		if !ok {
			return nil, nil, request.reject("invalid_target", "The resource isn't a URL on this application."), nil
		}
		request.Resource = &valid
	}

	challenge, method := query.Get("code_challenge"), query.Get("code_challenge_method")
	switch {
	case challenge == "" && !client.Confidential():
		return nil, nil, request.reject("invalid_request", "Public clients must send a PKCE code challenge."), nil
	case challenge == "":
	case method != "S256":
		return nil, nil, request.reject("invalid_request", "The code challenge method must be S256."), nil
	case !validChallenge(challenge):
		return nil, nil, request.reject("invalid_request", "The code challenge isn't a valid S256 challenge."), nil
	default:
		request.CodeChallenge, request.CodeChallengeMethod = &challenge, &method
	}

	return request, client, nil, nil
}

func (p *pending) reject(code, description string) *rejection {
	if p.errorPage {
		return &rejection{page: description}
	}

	return &rejection{redirectURI: p.RedirectURI, state: p.State, code: code, description: description}
}

func (s *Server) describe(ids []string) []Scope {
	described := []Scope{}
	for _, id := range ids {
		scope, ok := s.config.Scope(id)
		if !ok {
			scope = Scope{ID: id, Description: id}
		}
		described = append(described, Scope{ID: scope.ID, Description: scope.Description})
	}

	return described
}

// validChallenge reports whether challenge is a base64url SHA-256 digest: 43
// characters, as RFC 7636 makes them.
func validChallenge(challenge string) bool {
	return len(challenge) == 43 && !strings.ContainsFunc(challenge, func(c rune) bool {
		return !isAlphanumeric(c) && c != '-' && c != '_'
	})
}

// redirectMatches reports whether requested is the registered redirect URI. A
// loopback URI may use any port, as RFC 8252 section 7.3 asks, since native
// apps listen on whichever port is free.
func redirectMatches(registered, requested string) bool {
	if registered == requested {
		return true
	}
	want, err := url.Parse(registered)
	if err != nil {
		return false
	}
	got, err := url.Parse(requested)
	if err != nil {
		return false
	}

	return isLoopback(want) && isLoopback(got) &&
		want.Hostname() == got.Hostname() &&
		want.EscapedPath() == got.EscapedPath() &&
		want.RawQuery == got.RawQuery &&
		want.User == nil && got.User == nil &&
		want.Fragment == "" && got.Fragment == ""
}

func redirectHost(uri string) string {
	parsed, err := url.Parse(uri)
	if err != nil {
		return ""
	}

	return cmp.Or(parsed.Hostname(), parsed.Scheme)
}

func remember(r *web.Request, request *pending) {
	cutoff := date.Now(r).Unix() - pendingLifetime
	all, _ := r.Session().Value[[]pending](pendingKey)
	all = slices.DeleteFunc(all, func(other pending) bool { return other.CreatedAt <= cutoff })
	all = append(all, *request)
	all = all[max(len(all)-maxPending, 0):]
	r.Session().Put(pendingKey, all)
}

// take removes the pending request behind a consent screen's token from the
// session, returning it if it's still live, belongs to the signed-in user,
// and is for a device when device is set, or else for a redirect.
func take(r *web.Request, token string, device bool) (*pending, error) {
	all, _ := r.Session().Value[[]pending](pendingKey)
	i := slices.IndexFunc(all, func(request pending) bool {
		return subtle.ConstantTimeCompare([]byte(request.Token), []byte(token)) == 1 && (request.DeviceCodeID != "") == device
	})
	if i < 0 {
		return nil, nil
	}
	request := all[i]
	r.Session().Put(pendingKey, slices.Delete(all, i, i+1))

	userID, err := currentUserID(r)
	if err != nil {
		return nil, err
	}
	if request.CreatedAt <= date.Now(r).Unix()-pendingLifetime || request.UserID != userID {
		return nil, nil
	}

	return &request, nil
}

// currentUserID returns the signed-in user's ID. The OAuth tables keep it in
// integer columns.
func currentUserID(ctx context.Context) (int64, error) {
	id, err := strconv.ParseInt(auth.ID(ctx), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("passport: the user's ID %q isn't an integer, which the oauth tables need", auth.ID(ctx))
	}

	return id, nil
}

// withQuery returns uri with pairs of names and values added to its query
// string, leaving out empty values.
func withQuery(uri string, pairs ...string) string {
	parsed, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	added := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			added.Add(pairs[i], pairs[i+1])
		}
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery += "&"
	}
	parsed.RawQuery += added.Encode()

	return parsed.String()
}

func optional(value string) *string {
	if value == "" {
		return nil
	}

	return &value
}

func deref(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}
