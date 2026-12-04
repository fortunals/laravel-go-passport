package passport

import (
	"go.laravel.com/web"
)

// AuthorizationServerMetadata returns the metadata (RFC 8414) that tells
// clients where each endpoint is.
func (s *Server) AuthorizationServerMetadata() map[string]any {
	methods := []string{"none", "client_secret_basic", "client_secret_post"}
	metadata := map[string]any{
		"issuer":                                     s.issuer,
		"authorization_endpoint":                     s.appURL + "/oauth/authorize",
		"token_endpoint":                             s.appURL + "/oauth/token",
		"revocation_endpoint":                        s.appURL + "/oauth/revoke",
		"jwks_uri":                                   s.appURL + "/.well-known/jwks.json",
		"response_types_supported":                   []string{"code"},
		"response_modes_supported":                   []string{"query"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token", "client_credentials", GrantDeviceCode},
		"device_authorization_endpoint":              s.appURL + "/oauth/device/code",
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      methods,
		"revocation_endpoint_auth_methods_supported": methods,
		"scopes_supported":                           s.scopeIDs(),
	}
	if s.config.Registration.Enabled {
		metadata["registration_endpoint"] = s.appURL + "/oauth/register"
	}

	return metadata
}

// ProtectedResourceMetadata returns the metadata (RFC 9728) of a resource that
// takes this server's tokens, such as an MCP server at resource. Passport
// doesn't serve it: the resource's own package does, at
// /.well-known/oauth-protected-resource followed by the resource's path.
func (s *Server) ProtectedResourceMetadata(resource string) map[string]any {
	return map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{s.issuer},
		"scopes_supported":         s.scopeIDs(),
		"bearer_methods_supported": []string{"header"},
	}
}

func (s *Server) scopeIDs() []string {
	ids := []string{}
	for _, scope := range s.config.Scopes {
		ids = append(ids, scope.ID)
	}

	return ids
}

// showMetadata answers GET /.well-known/oauth-authorization-server, with any
// path after it.
func showMetadata(r *web.Request) *web.Response {
	return web.JSON(From(r).AuthorizationServerMetadata())
}

// showJWKS answers GET /.well-known/jwks.json, which lets resource servers
// check tokens themselves.
func showJWKS(r *web.Request) *web.Response {
	keys, err := From(r).Keys()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(keys.JWKS())
}
