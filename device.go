package passport

import (
	"context"
	"crypto/rand"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/inertia"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// GrantDeviceCode is the device authorization grant (RFC 8628), for devices
// without a browser or keyboard, such as a TV or a CLI: the device shows a
// code, and its user approves it on another device.
const GrantDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

// userCodeAlphabet has no vowels, so user codes spell no words, and no
// letters easily misread for others.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// DeviceCode is a device's pending authorization.
type DeviceCode struct {
	// ID is the SHA-256 hash of the device code the device polls with.
	ID string `json:"id"`
	// UserID is the user who approved the device, once one has.
	UserID   *string   `json:"user_id"`
	ClientID uuid.UUID `json:"client_id"`
	// UserCode is what the user types in: eight letters, kept without the
	// dash shown between its halves.
	UserCode string            `json:"user_code"`
	Scopes   db.JSON[[]string] `json:"scopes"`
	// Revoked is set when the user denies the device, or once it has its
	// tokens.
	Revoked        bool       `json:"revoked"`
	UserApprovedAt *time.Time `json:"user_approved_at"`
	LastPolledAt   *time.Time `json:"last_polled_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
}

func (DeviceCode) TableName() string { return "oauth_device_codes" }

type deviceRequest struct {
	ClientID     string  `json:"client_id"`
	ClientSecret string  `json:"client_secret"`
	Scope        *string `json:"scope"`
}

// requestDeviceCode answers POST /oauth/device/code: a device starts the flow,
// and gets a code to poll with and one for its user to type in.
func requestDeviceCode(r *web.Request) *web.Response {
	input, _ := r.Bind[deviceRequest]()
	client, failure, err := authenticateClient(r, input.ClientID, input.ClientSecret)
	if err != nil {
		return web.Fail(err)
	}
	if failure != nil {
		return failure.response()
	}
	if !client.HasGrantType(GrantDeviceCode) {
		return unauthorizedClient().response()
	}
	server := From(r)
	scopes, failure := server.requestedScopes(input.Scope)
	if failure != nil {
		return failure.response()
	}

	deviceCode := secret()
	record := DeviceCode{
		ID:        sha256Hex(deviceCode),
		ClientID:  client.ID,
		Scopes:    db.NewJSON(nonNil(scopes)),
		ExpiresAt: date.Now(r).Add(server.config.DeviceCodeLifetime),
	}
	// User codes are short, so one may already be pending: try another.
	for attempt := 0; ; attempt++ {
		record.UserCode = newUserCode()
		taken, err := model.Query[DeviceCode]().WhereEq("user_code", record.UserCode).Exists(r)
		if err != nil {
			return web.Fail(err)
		}
		if !taken {
			break
		}
		if attempt == 5 {
			return web.Abortf(http.StatusServiceUnavailable, "No user code is free. Try again.")
		}
	}
	if err := model.Create(r, &record); err != nil {
		return web.Fail(err)
	}

	verification := server.appURL + "/oauth/device"
	userCode := formatUserCode(record.UserCode)

	return noStore(web.JSON(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          verification,
		"verification_uri_complete": withQuery(verification, "user_code", userCode),
		"expires_in":                int64(server.config.DeviceCodeLifetime.Seconds()),
		"interval":                  int64(server.config.DevicePollingInterval.Seconds()),
	}))
}

// requestedScopes returns the scopes a token request asks for, each a
// registered one, or the default scopes when it names none.
func (s *Server) requestedScopes(scope *string) ([]string, *oauthError) {
	var scopes []string
	if scope != nil {
		scopes = strings.Fields(*scope)
	}
	for _, scope := range scopes {
		if _, ok := s.config.Scope(scope); !ok {
			return nil, badRequest("invalid_scope", "The request asks for a scope that doesn't exist.")
		}
	}
	if len(scopes) == 0 {
		scopes = slices.Clone(s.config.DefaultScopes)
	}

	return scopes, nil
}

// exchangeDeviceCode answers the token request a device polls with until its
// user approves or denies it.
func exchangeDeviceCode(ctx context.Context, client *Client, input tokenRequest) (*issued, *oauthError, error) {
	if !client.HasGrantType(GrantDeviceCode) {
		return nil, unauthorizedClient(), nil
	}
	if input.DeviceCode == "" {
		return nil, badRequest("invalid_request", "The request has no device code."), nil
	}
	code, err := find[DeviceCode](ctx, sha256Hex(input.DeviceCode))
	if err != nil {
		return nil, nil, err
	}
	if code == nil || code.ClientID != client.ID {
		return nil, invalidGrant("The device code is invalid."), nil
	}

	server, now := From(ctx), date.Now(ctx)
	switch {
	case code.Revoked && code.UserApprovedAt == nil:
		return nil, badRequest("access_denied", "The user denied the request."), nil
	case code.Revoked:
		return nil, invalidGrant("The device code has already been used."), nil
	case !code.ExpiresAt.After(now):
		return nil, badRequest("expired_token", "The device code has expired."), nil
	case code.UserApprovedAt == nil:
		tooSoon := code.LastPolledAt != nil && now.Sub(*code.LastPolledAt) < server.config.DevicePollingInterval
		if _, err := model.Query[DeviceCode]().WhereEq("id", code.ID).Update(ctx, db.Values{"last_polled_at": now}); err != nil {
			return nil, nil, err
		}
		if tooSoon {
			return nil, badRequest("slow_down", "The device is polling too often."), nil
		}

		return nil, badRequest("authorization_pending", "The user hasn't approved the device yet."), nil
	}

	spent, err := model.Query[DeviceCode]().WhereEq("id", code.ID).WhereEq("revoked", false).Update(ctx, db.Values{"revoked": true})
	if err != nil {
		return nil, nil, err
	}
	if spent == 0 {
		return nil, invalidGrant("The device code has already been used."), nil
	}
	answer, err := server.issue(ctx, grant{client: client, userID: code.UserID, scopes: code.Scopes.V, refresh: client.HasGrantType("refresh_token")})
	if answer != nil {
		answer.codeID = code.ID
	}

	return answer, nil, err
}

// showDevice answers GET /oauth/device: the page where the user types in the
// code their device shows.
func showDevice(r *web.Request) *web.Response {
	return devicePage(r, inertia.Props{"userCode": r.URL.Query().Get("user_code")})
}

// devicePage renders the oauth/device page, with props added to the ones it
// always has: userCode, the code typed in so far; status, approved or denied
// once the user has answered; and error, why a code wasn't accepted.
func devicePage(r *web.Request, props inertia.Props) *web.Response {
	all := inertia.Props{
		"userCode":     "",
		"status":       nil,
		"error":        nil,
		"authorizeUrl": urls.To(r, "/oauth/device/authorize"),
	}
	for key, value := range props {
		all[key] = value
	}

	return inertia.Render("oauth/device", all)
}

// showDeviceAuthorization answers GET /oauth/device/authorize?user_code=...:
// the consent screen for the device whose code the user typed in.
func (p *Passport[U]) showDeviceAuthorization(r *web.Request) *web.Response {
	typed := r.URL.Query().Get("user_code")
	code, err := pendingDeviceCode(r, normalizeUserCode(typed))
	if err != nil {
		return web.Fail(err)
	}
	if code == nil {
		return devicePage(r, inertia.Props{"userCode": typed, "error": "That code isn't valid, or it has expired. Check your device for a new one."}).
			WithStatus(http.StatusUnprocessableEntity)
	}
	client, err := FindClient(r, code.ClientID.String())
	if err != nil {
		return web.Fail(err)
	}
	if client == nil {
		return devicePage(r, inertia.Props{"userCode": typed, "error": "That device's application is no longer active."}).
			WithStatus(http.StatusUnprocessableEntity)
	}
	if !mayConnect(r, r.User[U](), client) {
		return web.Abortf(http.StatusForbidden, "You can't connect this application.")
	}

	request := &pending{
		Token:        str.Random(40),
		ClientID:     client.ID.String(),
		Scopes:       code.Scopes.V,
		DeviceCodeID: code.ID,
		CreatedAt:    date.Now(r).Unix(),
	}
	if request.UserID, err = currentUserID(r); err != nil {
		return web.Fail(err)
	}
	remember(r, request)

	return consentScreen(r, client, request, inertia.Props{
		"device":     true,
		"userCode":   formatUserCode(code.UserCode),
		"approveUrl": urls.To(r, "/oauth/device/authorize"),
		"denyUrl":    urls.To(r, "/oauth/device/authorize/deny"),
	})
}

// approveDevice answers POST /oauth/device/authorize: the user approves the
// device, which gets its tokens when it next polls.
func (p *Passport[U]) approveDevice(r *web.Request) *web.Response {
	input, _ := r.Bind[decision]()
	request, err := take(r, input.AuthToken, true)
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

	now := date.Now(r)
	approved, err := model.Query[DeviceCode]().
		WhereEq("id", request.DeviceCodeID).
		WhereEq("revoked", false).
		WhereNull("user_approved_at").
		WhereGt("expires_at", now).
		Update(r, db.Values{"user_id": request.UserID, "user_approved_at": now, "scopes": db.NewJSON(nonNil(scopes))})
	if err != nil {
		return web.Fail(err)
	}
	if approved == 0 {
		return expired()
	}
	if hook := From(r).config.Hooks.Approved; hook != nil {
		approval := Approval{GrantType: GrantDeviceCode, CodeID: request.DeviceCodeID, Client: client, UserID: request.UserID, Scopes: scopes}
		if err := hook(r, approval); err != nil {
			return web.Fail(err)
		}
	}

	return devicePage(r, inertia.Props{"status": "approved"})
}

// denyDevice answers POST /oauth/device/authorize/deny and
// DELETE /oauth/device/authorize: the user denies the device.
func (p *Passport[U]) denyDevice(r *web.Request) *web.Response {
	input, _ := r.Bind[decision]()
	request, err := take(r, input.AuthToken, true)
	if err != nil {
		return web.Fail(err)
	}
	if request == nil {
		return expired()
	}
	_, err = model.Query[DeviceCode]().
		WhereEq("id", request.DeviceCodeID).
		WhereNull("user_approved_at").
		Update(r, db.Values{"revoked": true})
	if err != nil {
		return web.Fail(err)
	}

	return devicePage(r, inertia.Props{"status": "denied"})
}

// pendingDeviceCode returns the device code a user may still approve, or nil.
func pendingDeviceCode(ctx context.Context, userCode string) (*DeviceCode, error) {
	if len(userCode) != 8 {
		return nil, nil
	}
	code, err := model.Query[DeviceCode]().
		WhereEq("user_code", userCode).
		WhereEq("revoked", false).
		WhereNull("user_approved_at").
		WhereGt("expires_at", date.Now(ctx)).
		First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &code, nil
}

// newUserCode returns eight random letters from userCodeAlphabet, about 34
// bits: enough, since the code entry page is throttled and codes expire.
func newUserCode() string {
	var code strings.Builder
	max := big.NewInt(int64(len(userCodeAlphabet)))
	for range 8 {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		code.WriteByte(userCodeAlphabet[n.Int64()])
	}

	return code.String()
}

// formatUserCode shows a user code as two halves, such as BDFG-HJKL.
func formatUserCode(code string) string {
	if len(code) != 8 {
		return code
	}

	return code[:4] + "-" + code[4:]
}

// normalizeUserCode reads a typed user code, ignoring case, spaces and dashes.
func normalizeUserCode(typed string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if !strings.ContainsRune(userCodeAlphabet, c) {
			return -1
		}

		return c
	}, typed)
}
