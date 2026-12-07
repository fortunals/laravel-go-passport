package passport

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"
)

// MakeKeys is passport:keys, which creates the RSA keys that sign access
// tokens, in storage/oauth-private.key and storage/oauth-public.key.
type MakeKeys struct{ force bool }

func (*MakeKeys) Name() string { return "passport:keys" }
func (*MakeKeys) Description() string {
	return "Create the RSA keys that sign access tokens"
}

func (c *MakeKeys) Flags(f *flag.FlagSet) {
	f.BoolVar(&c.force, "force", false, "Replace keys that already exist. Every token they signed stops working.")
}

func (c *MakeKeys) Run(ctx context.Context, out *console.Console) error {
	storage := config.From(ctx).App.StoragePath()
	private, public := filepath.Join(storage, privateKeyFile), filepath.Join(storage, publicKeyFile)
	if !c.force && (exists(private) || exists(public)) {
		return errors.New("passport's keys already exist: use --force to replace them, which ends every grant")
	}
	if err := writeKeys(out, storage); err != nil {
		return err
	}

	out.Success("Passport's keys are ready. Keep them out of git, and the same on every server.")

	return nil
}

// writeKeys makes a key pair and writes it to the key files under storage.
func writeKeys(out *console.Console, storage string) error {
	private, public := filepath.Join(storage, privateKeyFile), filepath.Join(storage, publicKeyFile)
	keys, err := out.Spin("Generating keys", GenerateKeys)
	if err != nil {
		return err
	}
	privatePEM, publicPEM, err := keys.PEM()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(storage, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(private, []byte(privatePEM), 0o600); err != nil {
		return err
	}
	// WriteFile keeps an existing file's mode, so a replaced key is narrowed too.
	if err := os.Chmod(private, 0o600); err != nil {
		return err
	}

	return os.WriteFile(public, []byte(publicPEM), 0o644)
}

// Install is passport:install, which readies Passport in one step: it creates
// the signing keys, unless they exist or come from the environment, and the
// personal access client, unless there is one. Run the migrations first.
type Install struct{}

func (*Install) Name() string { return "passport:install" }
func (*Install) Description() string {
	return "Create Passport's signing keys and personal access client"
}

func (*Install) Run(ctx context.Context, out *console.Console) error {
	storage := config.From(ctx).App.StoragePath()
	private, public := filepath.Join(storage, privateKeyFile), filepath.Join(storage, publicKeyFile)
	switch {
	case From(ctx).config.PrivateKey != "":
		out.Info("The signing key comes from PASSPORT_PRIVATE_KEY.")
	case exists(private) || exists(public):
		out.Info("The signing keys already exist.")
	default:
		if err := writeKeys(out, storage); err != nil {
			return err
		}
		out.Success("Created the signing keys. Keep them out of git, and the same on every server.")
	}

	_, err := PersonalAccessClient(ctx)
	switch {
	case err == nil:
		out.Info("The personal access client already exists.")
	case errors.Is(err, ErrNoPersonalAccessClient):
		client := Client{
			Name:         "Personal Access Client",
			RedirectURIs: db.NewJSON([]string{}),
			GrantTypes:   db.NewJSON([]string{GrantPersonalAccess}),
		}
		if err := model.Create(ctx, &client); err != nil {
			return err
		}
		out.Success("Created the personal access client.")
	default:
		return err
	}

	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)

	return err == nil
}

// MakeClient is passport:client, which creates an OAuth client, such as a
// first-party app or a service that gets tokens for itself.
type MakeClient struct {
	name              string
	redirectURIs      stringList
	public            bool
	clientCredentials bool
	personal          bool
	device            bool
	skipConsent       bool
	user              string
}

func (*MakeClient) Name() string        { return "passport:client" }
func (*MakeClient) Description() string { return "Create an OAuth client" }

func (c *MakeClient) Flags(f *flag.FlagSet) {
	c.redirectURIs = nil
	f.StringVar(&c.name, "name", "", "The client's name, which the consent screen shows")
	f.Var(&c.redirectURIs, "redirect-uri", "A URI the client may redirect users back to. Repeat it for several.")
	f.BoolVar(&c.public, "public", false, "A public client, such as a native or single-page app, which keeps no secret and must use PKCE")
	f.BoolVar(&c.clientCredentials, "client-credentials", false, "A client that gets tokens for itself with the client credentials grant")
	f.BoolVar(&c.device, "device", false, "A client for devices without a browser, such as a TV or a CLI, that use the device authorization grant")
	f.BoolVar(&c.personal, "personal", false, "The client that personal access tokens belong to")
	f.BoolVar(&c.skipConsent, "skip-consent", false, "Approve users' requests without a consent screen, for the application's own clients")
	f.StringVar(&c.user, "user", "", "The ID of the user who owns the client")
}

func (c *MakeClient) Run(ctx context.Context, out *console.Console) error {
	if c.personal && strings.TrimSpace(c.name) == "" {
		c.name = "Personal Access Client"
	}
	switch {
	case strings.TrimSpace(c.name) == "":
		return errors.New("a client needs a --name")
	case btoi(c.personal)+btoi(c.clientCredentials)+btoi(c.device) > 1:
		return errors.New("choose one of --personal, --client-credentials and --device")
	case c.personal, c.device:
	case !c.clientCredentials && len(c.redirectURIs) == 0:
		return errors.New("a client that signs users in needs at least one --redirect-uri")
	case c.clientCredentials && c.public:
		return errors.New("a client credentials client must keep a secret, so it can't be --public")
	}

	client := Client{
		Name:         c.name,
		RedirectURIs: db.NewJSON(nonNil(c.redirectURIs)),
		GrantTypes:   db.NewJSON([]string{"authorization_code", "refresh_token"}),
		SkipsConsent: c.skipConsent,
	}
	if c.clientCredentials {
		client.GrantTypes = db.NewJSON([]string{"client_credentials"})
	}
	if c.device {
		client.GrantTypes = db.NewJSON([]string{GrantDeviceCode, "refresh_token"})
	}
	if c.personal {
		// It authenticates nowhere, so it keeps no secret.
		client.GrantTypes = db.NewJSON([]string{GrantPersonalAccess})
		c.public = true
	}
	if c.user != "" {
		if err := From(ctx).config.checkUserID(c.user); err != nil {
			return err
		}
		client.UserID = &c.user
	}
	plain := ""
	if !c.public {
		plain = secret()
		hashed, err := hash.Make(ctx, plain)
		if err != nil {
			return err
		}
		client.Secret = &hashed
	}
	if err := model.Create(ctx, &client); err != nil {
		return err
	}

	out.Success("Client created.")
	out.Note("Client ID", client.ID.String())
	if plain != "" {
		out.Note("Client secret", plain)
		out.Warn("Store the secret now. Only its hash is kept, so it can't be shown again.")
	}

	return nil
}

// stringList is a flag that may be repeated.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)

	return nil
}

// Purge is passport:purge, which deletes expired and revoked authorization
// codes and tokens.
type Purge struct {
	days, hours      int
	revoked, expired bool
}

func (*Purge) Name() string { return "passport:purge" }
func (*Purge) Description() string {
	return "Delete expired and revoked authorization codes and tokens"
}

func (c *Purge) Flags(f *flag.FlagSet) {
	f.IntVar(&c.days, "days", 7, "Keep records that expired or were revoked within this many days")
	f.IntVar(&c.hours, "hours", 0, "Keep records that expired or were revoked within this many hours, in place of --days")
	f.BoolVar(&c.revoked, "revoked", false, "Only delete revoked tokens")
	f.BoolVar(&c.expired, "expired", false, "Only delete expired codes and tokens")
}

func (c *Purge) Run(ctx context.Context, out *console.Console) error {
	cutoff, now := daysAgo(ctx, c.days), date.Now(ctx)
	if c.hours > 0 {
		cutoff = now.Add(-time.Duration(c.hours) * time.Hour)
	}
	// Without either flag, both kinds go.
	purgeRevoked, purgeExpired := c.revoked || !c.expired, c.expired || !c.revoked

	var codes, expired int64
	if purgeExpired {
		authCodes, err := model.Query[AuthCode]().WhereLt("expires_at", cutoff).Delete(ctx)
		if err != nil {
			return err
		}
		deviceCodes, err := model.Query[DeviceCode]().WhereLt("expires_at", cutoff).Delete(ctx)
		if err != nil {
			return err
		}
		codes = authCodes + deviceCodes
	}

	// An access token stays while a refresh token can still replace it.
	tokens, err := model.Query[AccessToken]().
		WhereNotIn("id", refreshable(now)).
		WhereGroup(func(q *model.Builder[AccessToken]) *model.Builder[AccessToken] {
			if !purgeExpired {
				return q.WhereEq("revoked", true).WhereLt("updated_at", cutoff)
			}
			if !purgeRevoked {
				return q.WhereLt("expires_at", cutoff)
			}

			return q.WhereLt("expires_at", cutoff).OrWhereGroup(func(q *model.Builder[AccessToken]) *model.Builder[AccessToken] {
				return q.WhereEq("revoked", true).WhereLt("updated_at", cutoff)
			})
		}).
		Delete(ctx)
	if err != nil {
		return err
	}

	if purgeExpired {
		if expired, err = model.Query[RefreshToken]().WhereLt("expires_at", cutoff).Delete(ctx); err != nil {
			return err
		}
	}
	orphaned, err := model.Query[RefreshToken]().WhereNotIn("access_token_id", model.Query[AccessToken]().Select("id")).Delete(ctx)
	if err != nil {
		return err
	}

	out.Success(fmt.Sprintf("Deleted %d authorization codes, %d access tokens, and %d refresh tokens.", codes, tokens, expired+orphaned))

	return nil
}

// refreshable selects the access tokens a live refresh token can replace.
func refreshable(now any) *db.Query {
	return model.Query[RefreshToken]().WhereEq("revoked", false).WhereGt("expires_at", now).Select("access_token_id")
}

// PruneClients is passport:prune-clients, which deletes dynamically registered
// clients that hold no live token. Every connection attempt registers a
// client, retries included, and nobody owns them.
type PruneClients struct {
	days  int
	force bool
}

func (*PruneClients) Name() string { return "passport:prune-clients" }
func (*PruneClients) Description() string {
	return "Delete registered clients that hold no live token"
}

func (c *PruneClients) Flags(f *flag.FlagSet) {
	f.IntVar(&c.days, "days", 7, "Keep clients registered within this many days, which may be mid-handshake")
	f.BoolVar(&c.force, "force", false, "Delete them. Without it, the command only lists them.")
}

func (c *PruneClients) Run(ctx context.Context, out *console.Console) error {
	stale, err := staleClients(ctx, c.days)
	if err != nil {
		return err
	}
	if len(stale) == 0 {
		out.Infof("No registered clients older than %d days are without a live token.", c.days)

		return nil
	}
	rows := make([][]string, 0, len(stale))
	for _, client := range stale {
		rows = append(rows, []string{client.ID.String(), client.Name, client.CreatedAt.Format("2006-01-02 15:04:05")})
	}
	out.Table([]string{"Client", "Name", "Registered"}, rows)
	if !c.force {
		out.Warnf("%d clients would be deleted. Run again with --force.", len(stale))

		return nil
	}
	for _, client := range stale {
		if err := deleteClient(ctx, &client); err != nil {
			return err
		}
	}
	out.Success("Deleted " + strconv.Itoa(len(stale)) + " clients.")

	return nil
}

func staleClients(ctx context.Context, days int) ([]Client, error) {
	now := date.Now(ctx)
	unexpired := model.Query[AccessToken]().WhereEq("revoked", false).WhereGt("expires_at", now).Select("client_id")
	replaceable := model.Query[AccessToken]().WhereEq("revoked", false).WhereIn("id", refreshable(now)).Select("client_id")

	return model.Query[Client]().
		WhereEq("registered", true).
		WhereLt("created_at", daysAgo(ctx, days)).
		WhereNotIn("id", unexpired).
		WhereNotIn("id", replaceable).
		Get(ctx)
}

func deleteClient(ctx context.Context, client *Client) error {
	tokens := model.Query[AccessToken]().WhereEq("client_id", client.ID)
	if _, err := model.Query[RefreshToken]().WhereIn("access_token_id", tokens.Select("id")).Delete(ctx); err != nil {
		return err
	}
	if _, err := tokens.Delete(ctx); err != nil {
		return err
	}
	if _, err := model.Query[AuthCode]().WhereEq("client_id", client.ID).Delete(ctx); err != nil {
		return err
	}
	if _, err := model.Query[DeviceCode]().WhereEq("client_id", client.ID).Delete(ctx); err != nil {
		return err
	}

	return model.Delete(ctx, client)
}

func btoi(b bool) int {
	if b {
		return 1
	}

	return 0
}
