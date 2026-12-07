package passport

import (
	"context"

	"go.laravel.com/web"
)

// Hooks let another package, such as an OpenID Connect layer, take part in
// the grants. Each is optional. Set them from a function given to [New] or
// [Passport.Configure], keeping any hook already set:
//
//	passport.New[models.User](func(cfg *passport.Config) {
//		cfg.Hooks.Parameters = append(cfg.Hooks.Parameters, "nonce")
//	})
type Hooks struct {
	// Parameters are authorization request parameters, such as OpenID
	// Connect's nonce, that Passport keeps until the user answers, and hands
	// to Approved.
	Parameters []string
	// Approved is called when a user's approval makes a code: an
	// authorization code, or a device code its device may now exchange. It
	// runs after the code is saved, in the request that approves, so it has
	// the user's session. An error fails that request.
	Approved func(r *web.Request, approval Approval) error
	// Issuing is called before the token endpoint answers with new tokens,
	// for every grant, and may add members to the answer, such as an
	// id_token. An error fails the request.
	Issuing func(ctx context.Context, issuance *Issuance) error
}

// Approval is a user's approval of a client, which made a code.
type Approval struct {
	// GrantType is the grant the code is for: authorization_code, or
	// [GrantDeviceCode].
	GrantType string
	// CodeID is the code's record ID, the SHA-256 hash of the code: an
	// [AuthCode]'s, or a [DeviceCode]'s. [Issuance] names it again when the
	// code is exchanged.
	CodeID string
	Client *Client
	UserID string
	// Scopes are the scopes the user approved.
	Scopes []string
	// Parameters are the authorization request's parameters that
	// [Hooks.Parameters] names, those it sent. A device's approval has none.
	Parameters map[string]string
}

// Issuance is a token response the token endpoint is about to send.
type Issuance struct {
	// GrantType is the request's grant_type.
	GrantType string
	Client    *Client
	// UserID is the user the tokens act for, or nil for a client acting for
	// itself.
	UserID *string
	Scopes []string
	// AccessToken is the access token as the client receives it.
	AccessToken string
	// Token is the access token's record.
	Token *AccessToken
	// CodeID is the code exchanged, as [Approval] named it, for the
	// authorization code and device code grants. It's empty for others.
	CodeID string
	// Response holds members to add to the answer, such as id_token. Members
	// the answer already has keep their values.
	Response map[string]any
}
