package passport

import (
	"net/http"

	"go.laravel.com/web"
)

// AuthorizeTool allows a call of the MCP tool name when r's access token has
// the scope it needs: mcp:read for a read-only tool, and mcp:write for any
// other. mcp:use grants both. Without an HTTP request, such as over stdio, the
// person running the server is the user, so the call is allowed.
//
// It returns a 403 error that names the missing scope, which the model sees
// and can relay. Call it from the MCP server's per-tool authorization hook.
func AuthorizeTool(r *web.Request, name string, readOnly bool) error {
	if r == nil {
		return nil
	}
	scope := "mcp:write"
	if readOnly {
		scope = "mcp:read"
	}
	token, err := TokenOf(r)
	if err != nil {
		return err
	}
	if token != nil && token.Can(scope) {
		return nil
	}

	return web.Errorf(http.StatusForbidden, "The %q tool needs the %q scope. Reconnect and approve that access.", name, scope)
}
