// Package identity reads and writes an agent identity: its config (identity.toml), its
// client tokens (clients.json) and its audit log.
//
// An identity is one agent's keys and protocol settings. Identities never share keys. Its folder
// is <data dir>/identities/<name>/ (mode 0700). Nothing in it is a usable private key unless a key
// uses the file store.
package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Key purposes. A key is created for one purpose and used for it only.
const (
	PurposeAAuthDurable   = "aauth-durable"   // enrolls; names ephemeral keys (naming JWTs)
	PurposeAAuthEphemeral = "aauth-ephemeral" // signs AAuth requests; memory store
	PurposeOAuthClient    = "oauth-client"    // OAuth private_key_jwt client assertions
	PurposeDPoP           = "dpop"            // DPoP proofs
	PurposeRaw            = "raw"             // anything; only for keys created as raw
)

// Purposes a persistent key can be created with.
var Purposes = []string{PurposeAAuthDurable, PurposeOAuthClient, PurposeDPoP, PurposeRaw}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ErrNotFound means no identity of that name exists.
var ErrNotFound = errors.New("no such identity")

// Key is one private key in a key store, named by its URI.
type Key struct {
	Purpose   string         `toml:"purpose"`
	URI       string         `toml:"uri"`
	Alg       string         `toml:"alg"`
	Store     string         `toml:"store"`
	Hardware  bool           `toml:"hardware"`
	PublicJWK map[string]any `toml:"public_jwk"`
	Created   time.Time      `toml:"created"`
}

// AAuth is the identity's AAuth settings.
type AAuth struct {
	Provider    string   `toml:"provider"`
	Agent       string   `toml:"agent"`       // aauth:local@domain, written at enrollment
	DurableKey  string   `toml:"durable_key"` // a key name in Keys
	Servers     []string `toml:"servers"`     // what aauth-ephemeral keys may sign requests for
	TokenPath   string   `toml:"token_path,omitempty"`
	RefreshPath string   `toml:"refresh_path,omitempty"`
}

// Default provider endpoint paths (bootstrap -02 leaves them to the provider; these are
// aauth-go's).
const (
	DefaultTokenPath   = "/ap/token"
	DefaultRefreshPath = "/ap/refresh"
)

// TokenURL is the provider's enrollment (hwk issuance) endpoint.
func (a *AAuth) TokenURL() string { return a.endpoint(a.TokenPath, DefaultTokenPath) }

// RefreshURL is the provider's two-key refresh endpoint.
func (a *AAuth) RefreshURL() string { return a.endpoint(a.RefreshPath, DefaultRefreshPath) }

func (a *AAuth) endpoint(p, def string) string {
	if p == "" {
		p = def
	}
	return strings.TrimSuffix(a.Provider, "/") + p
}

// OAuthClient parameterizes an oauth-client key's policy.
type OAuthClient struct {
	ClientID string `toml:"client_id"`
	// Issuers are the issuer identifiers (RFC 8414) of the authorization servers the key is
	// registered with. An assertion's aud is exactly one of them (RFC 10070).
	Issuers     []string `toml:"issuers"`
	MaxLifetime Duration `toml:"max_lifetime,omitempty"` // default 5m
	// Audiences is the setting before RFC 10070 (token endpoint URLs allowed as aud). A key that
	// still has it and no issuers signs nothing until issuers are set.
	Audiences []string `toml:"audiences,omitempty"`
}

// ValidateIssuer checks that s has the form of an issuer identifier (RFC 8414 §2): an https URL
// with no query or fragment, or http on a loopback host for local testing.
func ValidateIssuer(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return fmt.Errorf("issuer %q: use the server's issuer identifier, an https URL with no query or fragment", s)
	}
	switch h := u.Hostname(); {
	case u.Scheme == "https":
	case u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1"):
	default:
		return fmt.Errorf("issuer %q: must be https (http only on localhost)", s)
	}
	return nil
}

// DPoP parameterizes a dpop key's policy.
type DPoP struct {
	Origins []string `toml:"origins"` // htu must be under one of these (scheme://host[:port])
}

// Duration is a time.Duration written as "5m" in TOML.
type Duration struct{ time.Duration }

// UnmarshalText reads "5m".
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

// MarshalText writes "5m0s".
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.Duration.String()), nil }

// Identity is one identity.toml.
type Identity struct {
	Name  string                  `toml:"name"`
	Keys  map[string]*Key         `toml:"keys"`
	AAuth *AAuth                  `toml:"aauth,omitempty"`
	OAuth map[string]*OAuthClient `toml:"oauth,omitempty"` // by key name
	DPoP  map[string]*DPoP        `toml:"dpop,omitempty"`  // by key name

	dir string
}

// Dir is the identity's folder.
func (id *Identity) Dir() string { return id.dir }

// ValidateName checks an identity or client name: lowercase letters, digits and hyphens.
func ValidateName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid name %q: use lowercase letters, digits and hyphens", name)
	}
	return nil
}

// Path is the identity folder for name under identities dir root.
func Path(root, name string) string { return filepath.Join(root, name) }

// Create makes a new, empty identity. It refuses an existing one.
func Create(root, name string) (*Identity, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	dir := Path(root, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("identity %q already exists", name)
		}
		return nil, err
	}
	id := &Identity{Name: name, Keys: map[string]*Key{}, dir: dir}
	return id, id.Save()
}

// Load reads identity name.
func Load(root, name string) (*Identity, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	dir := Path(root, name)
	var id Identity
	if _, err := toml.DecodeFile(filepath.Join(dir, "identity.toml"), &id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return nil, fmt.Errorf("identity %s: %w", name, err)
	}
	if id.Name != name {
		return nil, fmt.Errorf("identity %s: identity.toml names %q", name, id.Name)
	}
	if id.Keys == nil {
		id.Keys = map[string]*Key{}
	}
	id.dir = dir
	return &id, nil
}

// List names every identity under root.
func List(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && validName.MatchString(e.Name()) {
			if _, err := os.Stat(filepath.Join(root, e.Name(), "identity.toml")); err == nil {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

// Save writes identity.toml atomically, 0600.
func (id *Identity) Save() error {
	var b strings.Builder
	b.WriteString("# agentkey identity. Edit with the agentkey CLI; private keys are not in this file.\n")
	if err := toml.NewEncoder(&b).Encode(id); err != nil {
		return err
	}
	return WritePrivate(filepath.Join(id.dir, "identity.toml"), []byte(b.String()))
}

// ConfigFiles are the files whose change means the daemon must reload this identity.
func ConfigFiles(dir string) []string {
	return []string{filepath.Join(dir, "identity.toml"), filepath.Join(dir, "clients.json")}
}

// WritePrivate writes a 0600 file atomically: a reader never sees half of it.
func WritePrivate(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil { // an existing tmp kept its old mode
		return err
	}
	return os.Rename(tmp, path)
}

// --- client tokens ----------------------------------------------------------------------------

// Client is a program allowed to call this identity. Only the token's SHA-256 is stored.
type Client struct {
	TokenSHA256 string    `json:"token_sha256"`
	Scopes      []string  `json:"scopes,omitempty"` // empty: ["aauth"] (clients granted before scopes)
	Created     time.Time `json:"created"`
}

// Scopes a client can be granted.
const (
	ScopeKeys  = "keys"  // the core: list keys, create memory keys, sign/jws, sign/http-message
	ScopeAAuth = "aauth" // the AAuth module
	ScopeOAuth = "oauth" // the OAuth module
	ScopeDPoP  = "dpop"  // the DPoP module
)

// AllScopes is every scope.
var AllScopes = []string{ScopeKeys, ScopeAAuth, ScopeOAuth, ScopeDPoP}

// Has reports whether the client was granted scope.
func (c Client) Has(scope string) bool {
	if len(c.Scopes) == 0 {
		return scope == ScopeAAuth
	}
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// Clients reads clients.json (empty when absent).
func (id *Identity) Clients() (map[string]Client, error) {
	data, err := os.ReadFile(filepath.Join(id.dir, "clients.json"))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Client{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]Client{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("clients.json: %w", err)
	}
	return out, nil
}

func (id *Identity) saveClients(c map[string]Client) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WritePrivate(filepath.Join(id.dir, "clients.json"), data)
}

// Grant creates (or replaces) client name's token with scopes and returns it. Only its hash is
// kept.
func (id *Identity) Grant(name string, scopes []string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	if len(scopes) == 0 {
		scopes = []string{ScopeAAuth}
	}
	for _, s := range scopes {
		known := false
		for _, a := range AllScopes {
			known = known || a == s
		}
		if !known {
			return "", fmt.Errorf("unknown scope %q (scopes: %s)", s, strings.Join(AllScopes, ", "))
		}
	}
	clients, err := id.Clients()
	if err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := "akt_" + hex.EncodeToString(raw)
	clients[name] = Client{TokenSHA256: hashToken(token), Scopes: scopes, Created: time.Now().UTC().Truncate(time.Second)}
	return token, id.saveClients(clients)
}

// Revoke removes client name. It reports whether it existed.
func (id *Identity) Revoke(name string) (bool, error) {
	clients, err := id.Clients()
	if err != nil {
		return false, err
	}
	if _, ok := clients[name]; !ok {
		return false, nil
	}
	delete(clients, name)
	return true, id.saveClients(clients)
}

// ClientFor returns the client a token belongs to ("" when none). Constant time per client.
func ClientFor(clients map[string]Client, token string) string {
	if token == "" {
		return ""
	}
	h := []byte(hashToken(token))
	found := ""
	for name, c := range clients {
		if subtle.ConstantTimeCompare(h, []byte(c.TokenSHA256)) == 1 {
			found = name
		}
	}
	return found
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// --- audit log --------------------------------------------------------------------------------

// Audit appends one line to the identity's audit.log: who asked for what.
func (id *Identity) Audit(client string, pid int, op, detail string) {
	f, err := os.OpenFile(filepath.Join(id.dir, "audit.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s client=%s pid=%d op=%s %s\n", time.Now().UTC().Format(time.RFC3339), client, pid, op, detail)
}
