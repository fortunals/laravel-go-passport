package passport_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/web"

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

// recorder keeps what the hooks see.
type recorder struct {
	mu         sync.Mutex
	approvals  []passport.Approval
	issuances  []passport.Issuance
	sessionSet bool
}

func (rec *recorder) configure(cfg *passport.Config) {
	cfg.Hooks.Parameters = append(cfg.Hooks.Parameters, "nonce")
	cfg.Hooks.Approved = func(r *web.Request, approval passport.Approval) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.approvals = append(rec.approvals, approval)
		rec.sessionSet = r.HasSession()

		return nil
	}
	cfg.Hooks.Issuing = func(_ context.Context, issuance *passport.Issuance) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.issuances = append(rec.issuances, *issuance)
		issuance.Response["id_token"] = "minted-for-" + issuance.GrantType
		issuance.Response["access_token"] = "replaced"

		return nil
	}
}

func TestHooksSeeApprovalsAndAddToTokenResponses(t *testing.T) {
	rec := &recorder{}
	client := newAppFor(t, passport.New[User]().Configure(rec.configure))
	user := taylor(t, client)
	clientID := register(t, client)

	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use")+"&nonce=n-0S6_WzA2Mj")
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	if len(rec.approvals) != 1 {
		t.Fatalf("Approved ran %d times, want 1", len(rec.approvals))
	}
	approval := rec.approvals[0]
	if approval.GrantType != "authorization_code" || approval.Client.ID.String() != clientID || approval.UserID != strconv.FormatInt(user.ID, 10) {
		t.Errorf("the approval is %+v", approval)
	}
	if approval.Parameters["nonce"] != "n-0S6_WzA2Mj" || !rec.sessionSet {
		t.Errorf("the approval's parameters are %v and its session set is %v", approval.Parameters, rec.sessionSet)
	}

	tokens := exchange(client, clientID, code).AssertOK().
		AssertJSONPath("id_token", "minted-for-authorization_code").
		AssertJSONPath("token_type", "Bearer").
		JSON[map[string]any]()
	if tokens["access_token"] == "replaced" {
		t.Error("a hook replaced the access token")
	}
	issuance := rec.issuances[0]
	if issuance.CodeID != approval.CodeID || issuance.AccessToken != tokens["access_token"] || *issuance.UserID != strconv.FormatInt(user.ID, 10) {
		t.Errorf("the issuance is %+v, want the approved code's", issuance)
	}
	api(client, "/api/me", tokens["access_token"]).AssertOK()

	refresh(client, clientID, tokens["refresh_token"].(string)).AssertOK().
		AssertJSONPath("id_token", "minted-for-refresh_token")
	if rec.issuances[1].CodeID != "" {
		t.Errorf("a refresh names the code %q", rec.issuances[1].CodeID)
	}
}

func TestHooksSeeDeviceApprovals(t *testing.T) {
	rec := &recorder{}
	client := newAppFor(t, passport.New[User]().Configure(rec.configure))
	user := taylor(t, client)
	clientID := deviceClient(t, client)
	deviceCode, userCode := startDevice(t, client, clientID, "mcp:read")

	authToken := deviceConsent(t, client, user, userCode)
	client.ActingAs(user).WithHeader("X-Inertia", "true").Post("/oauth/device/authorize", url.Values{"auth_token": {authToken}}).AssertOK()

	if len(rec.approvals) != 1 || rec.approvals[0].GrantType != passport.GrantDeviceCode || rec.approvals[0].Parameters != nil {
		t.Fatalf("the approvals are %+v", rec.approvals)
	}
	poll(client, clientID, deviceCode).AssertOK().AssertJSONPath("id_token", "minted-for-"+passport.GrantDeviceCode)
	if rec.issuances[0].CodeID != rec.approvals[0].CodeID {
		t.Errorf("the device's issuance names %q, want %q", rec.issuances[0].CodeID, rec.approvals[0].CodeID)
	}
}

func TestAFailingHookFailsTheRequest(t *testing.T) {
	client := newAppWith(t, func(cfg *passport.Config) {
		cfg.Hooks.Issuing = func(context.Context, *passport.Issuance) error { return errors.New("no") }
	})
	user := taylor(t, client)
	clientID := register(t, client)
	_, authToken := consent(t, client, user, authorizeURL(clientID, "mcp:use"))
	code := param(t, approve(client, user, url.Values{"auth_token": {authToken}}), "code")

	exchange(client, clientID, code).AssertStatus(http.StatusInternalServerError)
}
