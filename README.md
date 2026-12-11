# Passport for Laravel for Go

An OAuth 2 authorization server for [Laravel for Go](https://go.laravel.com), after [Laravel Passport](https://github.com/laravel/passport): authorization codes with PKCE, rotating refresh tokens with reuse detection, client credentials, the device authorization grant (RFC 8628), personal access tokens, dynamic client registration (RFC 7591) for MCP clients such as Claude, a consent screen, revocation (RFC 7009), discovery (RFC 8414), and resource-bound tokens (RFC 8707).

The signing keys use Laravel Passport's file names, `storage/oauth-private.key` and `storage/oauth-public.key`, so an application moving from PHP can keep its keys.

## Install

```shell
go get github.com/reusserdesign/laravel-go-passport
```

In `bootstrap/app.go`, install the package for your user type:

```go
import passport "github.com/reusserdesign/laravel-go-passport"

Packages: []laravel.Package{
	passport.New[models.User](),
},
```

Passport needs what a new application already has:

- `auth.Session[models.User]{}` and `inertia.Middleware{...}` in the web group.
- A route named `login`, where guests sign in before the consent screen.
- A user type that implements `auth.Authenticatable`, as go.laravel.com v0.3.0 requires. The OAuth tables keep `user_id` as a big integer when the user's `ID` field is an integer. When it's text, such as a UUID or a ULID, Passport adds a migration that changes those columns to strings, as Laravel's `foreignIdFor` follows the related model's key. A user type without an `ID` field keeps big integers unless you set `cfg.TextUserIDs`:

  ```go
  passport.New[models.User](func(cfg *passport.Config) {
  	cfg.TextUserIDs = true
  })
  ```

  Either way, Passport holds the ID as `AuthIdentifier` gives it, so `Token.UserID`, `AccessToken.UserID` and the other records hold a string.

To limit who may connect, implement `passport.Connector` on the user. Passport asks when the consent screen opens, when the user approves, and on every request with a token:

```go
func (u User) MayConnect(ctx context.Context, client *passport.Client) bool {
	return u.IsAdmin()
}
```

Tokens find their user with `auth.ModelUsers`. If the application registers its own `auth.Users` (for example to leave out suspended accounts), hand it to Passport too: `passport.New[models.User]().WithUsers(models.Users{})`.

Then run the migrations, and create the signing keys and the personal access client:

```shell
laravel migrate
laravel passport:install
```

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `PASSPORT_PRIVATE_KEY`, `PASSPORT_PUBLIC_KEY` | `storage/oauth-private.key`, `storage/oauth-public.key` | PEM keys. `\n` may be written out. The public key is derived when only the private one is set. |
| `PASSPORT_ISSUER` | `APP_URL` | The `iss` of tokens and metadata |
| `PASSPORT_ACCESS_TOKEN_DAYS` | `30` | |
| `PASSPORT_REFRESH_TOKEN_DAYS` | `60` | |
| `PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS` | `365` | |
| `PASSPORT_REGISTRATION` | `true` | Opens `POST /oauth/register` |
| `PASSPORT_REDIRECT_DOMAINS` | `https://claude.ai,https://claude.com,http://localhost,http://127.0.0.1` | Origins registered redirect URIs must be on. `*` allows any, which lets anyone register a client that sends users anywhere after consent: avoid it. With `*`, errors for registered clients show a page rather than redirecting. |
| `PASSPORT_CUSTOM_SCHEMES` | none | Schemes native clients may redirect to, such as `cursor,vscode` |

In the `testing` environment without keys, a key is made once per process, so tests and CI need no key files.

Change anything else in code, such as the scopes (the MCP scopes `mcp:use`, `mcp:read` and `mcp:write` unless changed):

```go
passport.New[models.User](func(cfg *passport.Config) {
	cfg.Scopes = append(cfg.Scopes, passport.Scope{ID: "orders", Description: "Read your orders"})
	cfg.PurgeAfterDays = 30
})
```

## Routes

| Route | Group | |
| --- | --- | --- |
| `GET /oauth/authorize` | web | The consent screen, Inertia page `oauth/authorize` |
| `POST /oauth/authorize` | web, signed in | Approve |
| `POST /oauth/authorize/deny`, `DELETE /oauth/authorize` | web, signed in | Deny |
| `GET /oauth/connections`, `DELETE /oauth/connections/{client}` | web, signed in | The user's connected apps |
| `GET /oauth/device`, `GET /oauth/device/authorize` | web, signed in | Where users type in a device's code, Inertia page `oauth/device`, then its consent screen |
| `POST /oauth/device/authorize`, `POST /oauth/device/authorize/deny`, `DELETE /oauth/device/authorize` | web, signed in | Approve or deny a device |
| `POST /oauth/token`, `POST /oauth/revoke` | bare | Tokens |
| `POST /oauth/device/code` | bare, 30 a minute | A device starts the device flow |
| `POST /oauth/register` | bare, 10 a minute | Dynamic client registration |
| `GET /.well-known/oauth-authorization-server[/{path...}]`, `GET /.well-known/jwks.json` | bare | Discovery |

Browser clients, such as the MCP Inspector, call the bare endpoints from another origin. Allow `oauth/*`, `.well-known/*` and the MCP routes in the application's CORS settings, with the headers `authorization`, `content-type` and `mcp-*`, and expose `www-authenticate`.

### The consent screen

The application renders two Inertia pages:

- `oauth/authorize` gets `client` (`id`, `name`, `logoUri`, `clientUri`, `registered`, `redirectHost`), `scopes` and `includedScopes` (each `{id, description}`), `authToken`, `csrfToken`, `approveUrl` and `denyUrl`.
- `oauth/authorize-expired`, with a `409`, for a consent screen that went stale.

Approve and deny with native form posts of `_token` and `auth_token`, not Inertia visits, since the answer redirects to the client's site. To approve fewer scopes than the client asked for, such as read-only access, also post them as `scope`.

### Devices

Devices without a browser or keyboard, such as a TV or a CLI, use the device authorization grant (RFC 8628). Create their client with `passport:client --device`, adding `--public` when the device can't keep a secret. The device posts its `client_id` and `scope` to `/oauth/device/code` and shows the user the `user_code` and `verification_uri` it gets back, then polls `/oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code` and its `device_code`, every `interval` seconds, until the user answers.

The application renders one more Inertia page, `oauth/device`, which gets `userCode`, `authorizeUrl`, `error` (why a code wasn't accepted, with a `422`) and `status` (`approved` or `denied` once the user answers). Its form sends `user_code` to `authorizeUrl` with a `GET`. A valid code opens the `oauth/authorize` consent screen with `device: true` and `userCode` added, whose approve and deny URLs lead back to `oauth/device`. Code entry is limited to 10 tries a minute for each user. The device's link, `verification_uri_complete`, only fills in the code on `oauth/device`, so the user still submits it. Since anyone can start a device flow and send someone the code, the consent screen should ask, when `device` is set, whether the device showing this code is in front of them.

## Guarding API routes

`passport.Authenticate[U]()` lets through requests whose bearer token acts for a user, who `r.User` then returns. A client credentials token acts for no user, so check those with `passport.RequireAny` or `passport.RequireAll`, which answer `401` without a live token and `403` with `WWW-Authenticate: Bearer error="insufficient_scope"`:

```go
func API(route *routing.Router, cfg *config.Config) {
	route.Middleware(passport.Authenticate[models.User]()).Get("/me", users.Me)
	route.Middleware(passport.RequireAll("orders")).Get("/orders", orders.Index)
}
```

`passport.RequireClient` is for routes that only other services call: it takes only a client credentials token, which acts for no user, with every scope it names, and answers `401` to a token that acts for a user:

```go
route.Middleware(passport.RequireClient("orders")).Post("/webhooks/orders", orders.Sync)
```

`passport.TokenOf(r)` returns the request's token, and `token.Can(scope)` checks a scope, including those a granted scope implies.

## Personal access tokens

Users can make tokens for themselves, such as to call the API from a script, without an OAuth flow. They belong to the personal access client, which `passport:client --personal` creates:

```go
token, err := passport.CreateToken(r, user.ID, "Deploy script", "orders")
// Show token.PlainText once: only its record is kept.
```

A token takes registered scopes, or `passport.AllScopes` (`*`), which grants every scope and which only personal access tokens may hold. It lasts `PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS` and has no refresh token. `passport.Tokens(ctx, userID)` lists a user's live tokens for a settings page, and `passport.RevokeToken(ctx, userID, id)` revokes one. Each takes the user's ID as the user type declares it, an integer or a string. They aren't among the user's `passport.Connections`.

## The application's own JavaScript

An application's front end can call its own API without handling tokens. Add `passport.CreateFreshAPIToken{}` to the web group, after `auth.Session`:

```go
m.Web.Append(passport.CreateFreshAPIToken{})
```

It gives a signed-in user's browser an encrypted `laravel_token` cookie on each `GET`, lasting as long as a session. `passport.Authenticate` accepts the cookie when the request also carries the session's CSRF token in an `X-CSRF-TOKEN` header, or in the `X-XSRF-TOKEN` header that Axios sends from the `XSRF-TOKEN` cookie, so another site can't use it. Such a request acts for the user with every scope, and `passport.TokenOf(r).Transient` is set. `cfg.Cookie` renames the cookie, and `cfg.IgnoreCSRFToken` drops the CSRF check.

## Guarding MCP servers

Guard the MCP route with `passport.Authenticate[models.User]()`, and check each tool's scope from the MCP server's per-tool authorization hook. Read-only tools need `mcp:read`, others `mcp:write`, and `mcp:use` grants both:

```go
err := passport.AuthorizeTool(r, tool.Name, tool.ReadOnly)
```

It returns a `403` error naming the missing scope, which the model sees. With a nil request, such as over stdio, the call is allowed.

MCP clients name the server they want a token for in the `resource` parameter (RFC 8707). The token's audience is then that URL, and it works only on requests to it, so a token for one MCP server can't reach another. A resource must be a URL on this application.

Passport doesn't serve protected resource metadata (RFC 9728): the MCP package does, at `/.well-known/oauth-protected-resource/...`. `passport.From(ctx).ProtectedResourceMetadata(resource)` builds it, naming this server.

## Events

Passport dispatches `passport.AccessTokenCreated` for each access token it issues, `passport.RefreshTokenCreated` for each refresh token, and `passport.AccessTokenRevoked` for each live access token it revokes, whether through `/oauth/revoke`, a refresh, a disconnection, `passport.RevokeToken`, or a reused code or refresh token ending a grant. Listen for them as for any event:

```go
event.Listen(func(ctx context.Context, e passport.AccessTokenCreated) error {
	return audit.Record(ctx, "token.created", e.TokenID)
})
```

## Building on Passport

Another package, such as an OpenID Connect layer, can take part in the grants through `cfg.Hooks`, set from a function given to `passport.New` or `Passport.Configure`:

- `Parameters` names authorization request parameters, such as `nonce`, that Passport keeps until the user answers.
- `Approved` runs when a user's approval makes a code, an authorization code or a device's, in the request that approves, with the user's session and those parameters.
- `Issuing` runs before the token endpoint answers, for every grant, and may add members to the answer, such as `id_token`. It names the code exchanged, if any, as `Approved` did.

`Passport.Users` returns what finds the users that tokens act for.

## Commands

| Command | |
| --- | --- |
| `passport:install` | Create the signing keys, unless they exist or come from the environment, and the personal access client, unless there is one. |
| `passport:keys [--force]` | Create the signing keys. `--force` replaces them and ends every grant. |
| `passport:client --name=... [--redirect-uri=...]... [--public] [--client-credentials] [--skip-consent] [--user=ID]` | Create a client. The secret is shown once. |
| `passport:client --personal [--name=...]` | Create the personal access client. |
| `passport:client --device --name=... [--public]` | Create a client for devices. |
| `passport:purge [--days=7] [--hours=N] [--revoked] [--expired]` | Delete expired and revoked codes and tokens. `--hours` replaces `--days`, and `--revoked` or `--expired` deletes only that kind. Scheduled daily. |
| `passport:prune-clients [--days=7] [--force]` | Delete registered clients without a live token. Scheduled weekly. |

## Testing an application

Package `passporttest` lets an application's tests call guarded routes without an OAuth flow, as Laravel Passport's `Passport::actingAs` and `actingAsClient` do:

```go
import "github.com/reusserdesign/laravel-go-passport/passporttest"

passporttest.ActingAs(t, client, user, "orders").Get("/api/orders").AssertOK()
passporttest.ActingAsClient(t, client, nil, "orders").Post("/webhooks/orders", body).AssertOK()
```

Each sends a real access token, so scopes, `passport.RequireClient` and `passport.TokenOf` behave as in production. `passport.IssueToken` issues such a token directly, skipping the grants' checks, for tests and other trusted code.

## Differences from Laravel Passport

- No password or implicit grants. OAuth 2.1 drops both, and Laravel Passport turns them off by default. Use the authorization code grant with PKCE, or the device grant for devices without a browser.
- One user type for each install, rather than a provider for each client.
- Client secrets are always hashed, and codes and refresh tokens are kept only as hashes.
- Beyond Passport: dynamic client registration, discovery and JWKS, revocation (RFC 7009), resource-bound tokens (RFC 8707), refresh token reuse detection, and MCP scopes.

## Testing this package

```shell
go test ./...
```

The tests use SQLite in memory. To run them on PostgreSQL or MySQL, name a database in `PASSPORT_TEST_DATABASE_URL`, and they run in copies beside it, such as `passport_test_1`, which they create and wipe:

```shell
PASSPORT_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/passport go test ./...
```
