package passport

import (
	"slices"
	"strings"
	"testing"

	"go.laravel.com/config"
)

func TestTokensVerifyUntilTheyExpire(t *testing.T) {
	keys := testKeys()
	token, err := keys.Sign(map[string]any{"sub": "1", "exp": 1000})
	if err != nil {
		t.Fatal(err)
	}

	if claims, ok := keys.Verify(token, 900); !ok || claims["sub"] != "1" {
		t.Errorf("a current token failed: %v", claims)
	}
	if _, ok := keys.Verify(token, 1000+leeway); ok {
		t.Errorf("an expired token passed")
	}
}

func TestTamperedAndUnsignedTokensFail(t *testing.T) {
	keys := testKeys()
	token, _ := keys.Sign(map[string]any{"sub": "1", "exp": 1000})
	parts := strings.Split(token, ".")
	forged := parts[0] + "." + b64.EncodeToString([]byte(`{"sub":"2","exp":1000}`)) + "." + parts[2]
	unsigned := b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."

	for _, token := range []string{forged, unsigned} {
		if _, ok := keys.Verify(token, 900); ok {
			t.Errorf("%s passed", token)
		}
	}
}

func TestKeysRoundTripThroughPEM(t *testing.T) {
	keys := testKeys()
	private, public, err := keys.PEM()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := KeysFromPEM(private, public)
	if err != nil || loaded.KID() != keys.KID() {
		t.Fatalf("the keys didn't load back: %v", err)
	}

	other, _ := GenerateKeys()
	_, otherPublic, _ := other.PEM()
	if _, err := KeysFromPEM(private, otherPublic); err == nil {
		t.Errorf("a public key of another pair was accepted")
	}
}

func TestSettingsComeFromTheEnvironment(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(map[string]string{
		"PASSPORT_ACCESS_TOKEN_DAYS": "1",
		"PASSPORT_REDIRECT_DOMAINS":  "https://claude.ai/, https://example.com",
		"PASSPORT_CUSTOM_SCHEMES":    "cursor vscode",
		"PASSPORT_PRIVATE_KEY":       `-----BEGIN-----\nabc`,
	}))

	if cfg.AccessTokenLifetime.Hours() != 24 || cfg.RefreshTokenLifetime.Hours() != 60*24 {
		t.Errorf("the lifetimes are %v and %v", cfg.AccessTokenLifetime, cfg.RefreshTokenLifetime)
	}
	if !slices.Equal(cfg.Registration.RedirectDomains, []string{"https://claude.ai", "https://example.com"}) {
		t.Errorf("the redirect domains are %v", cfg.Registration.RedirectDomains)
	}
	if !slices.Equal(cfg.Registration.CustomSchemes, []string{"cursor", "vscode"}) {
		t.Errorf("the custom schemes are %v", cfg.Registration.CustomSchemes)
	}
	if cfg.PrivateKey != "-----BEGIN-----\nabc" || !cfg.Registration.Enabled {
		t.Errorf("the private key is %q and registration is %v", cfg.PrivateKey, cfg.Registration.Enabled)
	}

	defaults := configFromEnv(config.NewEnv(nil))
	if !slices.Contains(defaults.Registration.RedirectDomains, "https://claude.ai") || !slices.Contains(defaults.Registration.RedirectDomains, "http://localhost") {
		t.Errorf("the default redirect domains are %v", defaults.Registration.RedirectDomains)
	}
}

func TestScopesExpandToWhatTheyInclude(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(nil))

	expanded := cfg.Expand([]string{"mcp:use"})
	slices.Sort(expanded)
	if !slices.Equal(expanded, []string{"mcp:read", "mcp:use", "mcp:write"}) {
		t.Errorf("mcp:use expands to %v", expanded)
	}
	if got := cfg.Expand([]string{"mcp:read"}); !slices.Equal(got, []string{"mcp:read"}) {
		t.Errorf("mcp:read expands to %v", got)
	}
}

func TestPKCEChecksTheVerifierAgainstTheS256Challenge(t *testing.T) {
	verifier, challenge := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	if !pkceMatches(challenge, verifier) {
		t.Errorf("the RFC 7636 example failed")
	}
	if pkceMatches(challenge, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXK") || pkceMatches(challenge, "short") {
		t.Errorf("a wrong verifier passed")
	}
	if !validChallenge(challenge) || validChallenge("too-short") || validChallenge(strings.Replace(challenge, "-", "+", 1)) {
		t.Errorf("challenges aren't checked as base64url digests")
	}
}

func TestLoopbackRedirectsMayUseAnyPort(t *testing.T) {
	for _, c := range []struct {
		registered, requested string
		want                  bool
	}{
		{"http://127.0.0.1/callback", "http://127.0.0.1:53682/callback", true},
		{"http://localhost:1234/cb", "http://localhost:9999/cb", true},
		{"http://localhost/cb", "http://localhost:9999/other", false},
		{"https://claude.ai/cb", "https://claude.ai:8443/cb", false},
		{"http://127.0.0.1/cb", "http://localhost/cb", false},
	} {
		if got := redirectMatches(c.registered, c.requested); got != c.want {
			t.Errorf("redirectMatches(%q, %q) = %v, want %v", c.registered, c.requested, got, c.want)
		}
	}
}

func TestRegisteredRedirectURIsMustBeOnAPermittedDomain(t *testing.T) {
	settings := &RegistrationConfig{
		RedirectDomains: []string{"https://claude.ai", "http://localhost"},
		CustomSchemes:   []string{"cursor"},
	}

	for uri, allowed := range map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":        true,
		"http://localhost:6274/oauth/callback":           true,
		"cursor://anysphere.cursor-mcp/oauth/callback":   true,
		"https://claude.ai.evil.com/cb":                  false,
		"http://127.0.0.1:6274/cb":                       false,
		"https://user:pass@claude.ai/cb":                 false,
		"https://claude.ai/cb#fragment":                  false,
		"https://claude.ai/" + strings.Repeat("a", 1024): false,
		"vscode://callback":                              false,
		"cursor:callback":                                false,
	} {
		if got := checkRedirectURI(uri, settings) == ""; got != allowed {
			t.Errorf("%s allowed %v, want %v", uri, got, allowed)
		}
	}
}

func TestEscapedLineBreaksInKeysAreRestored(t *testing.T) {
	if got := keyFromEnv(`a\nb`); got != "a\nb" {
		t.Errorf("the key is %q", got)
	}
}

func TestPublicKeyIsTheKeysPublicKey(t *testing.T) {
	keys := testKeys()

	if keys.PublicKey() == nil || !keys.PublicKey().Equal(&keys.private.PublicKey) {
		t.Error("PublicKey isn't the key's")
	}
}

func TestSignWithTypeSetsTheHeadersTyp(t *testing.T) {
	keys := testKeys()
	token, err := keys.SignWithType("logout+jwt", map[string]any{"sub": "1", "exp": 4102444800})
	if err != nil {
		t.Fatal(err)
	}
	header, _ := b64.DecodeString(strings.Split(token, ".")[0])
	if !strings.Contains(string(header), `"typ":"logout+jwt"`) {
		t.Errorf("the header is %s", header)
	}
	if _, ok := keys.Verify(token, 0); !ok {
		t.Error("the token doesn't verify")
	}
}
