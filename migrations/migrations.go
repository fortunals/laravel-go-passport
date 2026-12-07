// Package migrations creates Passport's tables, which take Laravel Passport's
// names.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

var All = []db.Migration{
	{Name: "2026_12_03_000001_create_oauth_clients_table", Run: createClientsTable},
	{Name: "2026_12_03_000002_create_oauth_auth_codes_table", Run: createAuthCodesTable},
	{Name: "2026_12_03_000003_create_oauth_access_tokens_table", Run: createAccessTokensTable},
	{Name: "2026_12_03_000004_create_oauth_refresh_tokens_table", Run: createRefreshTokensTable},
	{Name: "2026_12_03_000005_add_resource_to_oauth_tables", Run: addResourceToTables},
	{Name: "2026_12_04_000001_create_oauth_device_codes_table", Run: createDeviceCodesTable},
}

func createClientsTable(ctx context.Context) error {
	return schema.Create(ctx, "oauth_clients", func(table *schema.Blueprint) {
		table.UUID("id").Primary()
		table.ForeignID("user_id").Nullable().Index()
		table.String("name")
		table.String("secret").Nullable()
		table.JSON("redirect_uris")
		table.JSON("grant_types")
		table.Boolean("skips_consent").Default(false)
		table.Boolean("registered").Default(false)
		table.String("logo_uri").Length(2048).Nullable()
		table.String("client_uri").Length(2048).Nullable()
		table.Boolean("revoked").Default(false)
		table.Timestamps()
	})
}

func createAuthCodesTable(ctx context.Context) error {
	return schema.Create(ctx, "oauth_auth_codes", func(table *schema.Blueprint) {
		table.String("id").Length(80).Primary()
		table.ForeignID("user_id").Index()
		table.ForeignUUID("client_id").Index()
		table.JSON("scopes")
		table.Text("redirect_uri").Nullable()
		table.String("code_challenge").Nullable()
		table.String("code_challenge_method").Length(10).Nullable()
		table.Boolean("revoked").Default(false)
		table.Timestamp("expires_at")
	})
}

func createAccessTokensTable(ctx context.Context) error {
	return schema.Create(ctx, "oauth_access_tokens", func(table *schema.Blueprint) {
		table.String("id").Length(80).Primary()
		table.ForeignID("user_id").Nullable().Index()
		table.ForeignUUID("client_id").Index()
		table.String("name").Nullable()
		table.JSON("scopes")
		table.Boolean("revoked").Default(false)
		table.Timestamps()
		table.Timestamp("expires_at")
	})
}

func createRefreshTokensTable(ctx context.Context) error {
	return schema.Create(ctx, "oauth_refresh_tokens", func(table *schema.Blueprint) {
		table.String("id").Length(80).Primary()
		table.String("access_token_id").Length(80).Index()
		table.Boolean("revoked").Default(false)
		table.Timestamp("expires_at")
	})
}

// addResourceToTables records the resource each code and token is for
// (RFC 8707), such as an MCP server's URL.
func addResourceToTables(ctx context.Context) error {
	for _, table := range []string{"oauth_auth_codes", "oauth_access_tokens"} {
		err := schema.Alter(ctx, table, func(table *schema.Blueprint) {
			table.Text("resource").Nullable()
		})
		if err != nil {
			return err
		}
	}

	return nil
}

// createDeviceCodesTable holds the device authorization grant's pending
// codes (RFC 8628).
func createDeviceCodesTable(ctx context.Context) error {
	return schema.Create(ctx, "oauth_device_codes", func(table *schema.Blueprint) {
		table.String("id").Length(80).Primary()
		table.ForeignID("user_id").Nullable().Index()
		table.ForeignUUID("client_id").Index()
		table.String("user_code").Length(8).Unique()
		table.JSON("scopes")
		table.Boolean("revoked").Default(false)
		table.Timestamp("user_approved_at").Nullable()
		table.Timestamp("last_polled_at").Nullable()
		table.Timestamp("expires_at")
	})
}

// TextUserIDs changes each user_id from a big integer to text, for users
// whose IDs are UUIDs, ULIDs or any other key that isn't an integer. Passport
// runs it when Config.TextUserIDs is set. IDs already stored keep their value.
var TextUserIDs = db.Migration{Name: "2026_12_07_000001_keep_oauth_user_ids_as_text", Run: keepUserIDsAsText}

func keepUserIDsAsText(ctx context.Context) error {
	required := map[string]bool{"oauth_auth_codes": true}
	for _, table := range []string{"oauth_clients", "oauth_auth_codes", "oauth_access_tokens", "oauth_device_codes"} {
		err := schema.Alter(ctx, table, func(blueprint *schema.Blueprint) {
			column := blueprint.String("user_id")
			if !required[table] {
				column.Nullable()
			}
			column.Change()
		})
		if err != nil {
			return err
		}
	}

	return nil
}
