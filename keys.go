package passport

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// The key files passport:keys writes, under storage. Laravel Passport uses the
// same names, so an application moving from PHP keeps its keys, and with them
// every grant.
const (
	privateKeyFile = "oauth-private.key"
	publicKeyFile  = "oauth-public.key"
)

// leeway is how far, in seconds, a resource server's clock may drift from ours.
const leeway = 30

var b64 = base64.RawURLEncoding

// Keys are the RSA key pair that signs access tokens as RS256 JWTs.
type Keys struct {
	private *rsa.PrivateKey
	public  *rsa.PublicKey
	kid     string
}

// loadKeys reads the keys from cfg, then from the key files under storage.
// When testing without either, it uses a key made once per process, so tests
// and CI need no key files.
func loadKeys(cfg *Config, storage string, testing bool) (*Keys, error) {
	private, public := cfg.PrivateKey, cfg.PublicKey
	if private == "" {
		private = readFile(filepath.Join(storage, privateKeyFile))
	}
	if public == "" && cfg.PrivateKey == "" {
		public = readFile(filepath.Join(storage, publicKeyFile))
	}

	switch {
	case private != "":
		return KeysFromPEM(private, public)
	case public != "":
		key, err := readPublic(public)
		if err != nil {
			return nil, err
		}

		return newKeys(nil, key), nil
	case testing:
		return testKeys(), nil
	}

	return nil, errors.New("passport has no signing key: run `laravel passport:keys`, or set PASSPORT_PRIVATE_KEY")
}

func readFile(path string) string {
	data, _ := os.ReadFile(path)

	return string(data)
}

// KeysFromPEM reads a PEM private key, PKCS #8 or PKCS #1, and optionally its
// public key, which must match it.
func KeysFromPEM(private, public string) (*Keys, error) {
	key, err := readPrivate(private)
	if err != nil {
		return nil, err
	}
	if public != "" {
		given, err := readPublic(public)
		if err != nil {
			return nil, err
		}
		if !given.Equal(&key.PublicKey) {
			return nil, errors.New("passport's public key doesn't match its private key")
		}
	}

	return newKeys(key, &key.PublicKey), nil
}

// GenerateKeys makes a new 3072-bit key pair.
func GenerateKeys() (*Keys, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}

	return newKeys(key, &key.PublicKey), nil
}

var testKeys = sync.OnceValue(func() *Keys {
	keys, err := GenerateKeys()
	if err != nil {
		panic(err)
	}

	return keys
})

func newKeys(private *rsa.PrivateKey, public *rsa.PublicKey) *Keys {
	n, e := public.N.Bytes(), big.NewInt(int64(public.E)).Bytes()
	sum := sha256.Sum256(append(n, e...))

	return &Keys{private: private, public: public, kid: b64.EncodeToString(sum[:16])}
}

func readPrivate(text string) (*rsa.PrivateKey, error) {
	invalid := errors.New("passport's private key isn't a readable RSA key")
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, invalid
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, invalid
	}

	return key, nil
}

func readPublic(text string) (*rsa.PublicKey, error) {
	invalid := errors.New("passport's public key isn't a readable RSA key")
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, invalid
	}
	if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(*rsa.PublicKey)
	if err != nil || !ok {
		return nil, invalid
	}

	return key, nil
}

// PEM returns the private and public keys as PEM, PKCS #8 and PKIX.
func (k *Keys) PEM() (private, public string, err error) {
	if k.private == nil {
		return "", "", errors.New("these keys have no private key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k.private)
	if err != nil {
		return "", "", err
	}
	pub, err := x509.MarshalPKIXPublicKey(k.public)
	if err != nil {
		return "", "", err
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})), nil
}

// KID is the key's ID, the kid of the tokens it signs.
func (k *Keys) KID() string {
	return k.kid
}

// PublicKey returns the public key, which checks the tokens the keys sign.
func (k *Keys) PublicKey() *rsa.PublicKey {
	return k.public
}

// Sign signs claims as an RS256 JWT.
func (k *Keys) Sign(claims map[string]any) (string, error) {
	return k.SignWithType("JWT", claims)
}

// SignWithType signs claims as an RS256 JWT whose header's typ is typ, such
// as logout+jwt, which OpenID Connect Back-Channel Logout recommends for its
// logout tokens so they can't be mistaken for other JWTs.
func (k *Keys) SignWithType(typ string, claims map[string]any) (string, error) {
	if k.private == nil {
		return "", errors.New("passport has only a public key, so it can't sign tokens")
	}
	header, err := json.Marshal(map[string]string{"typ": typ, "alg": "RS256", "kid": k.kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, k.private, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}

	return input + "." + b64.EncodeToString(signature), nil
}

// Verify returns the claims of a JWT these keys signed, if its signature is
// good and it's current at now, in seconds since the epoch.
func (k *Keys) Verify(token string, now int64) (map[string]any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if !decodeSegment(parts[0], &header) || header.Alg != "RS256" {
		return nil, false
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(k.public, crypto.SHA256, digest[:], signature) != nil {
		return nil, false
	}

	var claims map[string]any
	if !decodeSegment(parts[1], &claims) || claims == nil {
		return nil, false
	}
	exp, ok := claims["exp"].(float64)
	if !ok || now >= int64(exp)+leeway {
		return nil, false
	}
	if nbf, ok := claims["nbf"].(float64); ok && now+leeway < int64(nbf) {
		return nil, false
	}

	return claims, true
}

func decodeSegment(segment string, into any) bool {
	data, err := b64.DecodeString(segment)

	return err == nil && json.Unmarshal(data, into) == nil
}

// JWKS returns the public key as a JSON Web Key Set, for
// /.well-known/jwks.json.
func (k *Keys) JWKS() map[string]any {
	return map[string]any{"keys": []map[string]string{{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": k.kid,
		"n":   b64.EncodeToString(k.public.N.Bytes()),
		"e":   b64.EncodeToString(big.NewInt(int64(k.public.E)).Bytes()),
	}}}
}
