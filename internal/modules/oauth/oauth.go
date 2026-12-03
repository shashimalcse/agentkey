// Package oauth is the OAuth module: client assertions for private_key_jwt client
// authentication (RFC 7523 §2.2, RFC 7521, OpenID Connect Core §9), and the JWKS a client
// registers with its authorization server.
//
// It builds the assertion from the key's OAuth settings (client_id, the issuers of the servers it
// is registered with, maximum lifetime) and has the core sign it, so the oauth-client policy
// applies: iss = sub = client_id, aud = one issuer identifier as the sole value (RFC 10070), typ
// client-authentication+jwt, a short exp, a fresh jti.
//
// The caller must name the issuer of the server it sends the assertion to, never a value from that
// server's metadata such as its token endpoint: when one key is registered with several servers,
// that choice is what stops audience injection (formal/README.md).
package oauth

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shashimalcse/agentkey/internal/core"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/policy"
)

// DefaultLifetime of an assertion, unless the key's max_lifetime is shorter.
const DefaultLifetime = 60 * time.Second

// InputError is a request the module can't serve as asked (an unknown or ambiguous key or
// issuer). The API maps it to 400.
type InputError struct{ Reason string }

func (e *InputError) Error() string { return e.Reason }

// Module issues client assertions for every identity of a Core.
type Module struct {
	Core *core.Core
	Now  func() time.Time
}

// New returns a module on c.
func New(c *core.Core) *Module { return &Module{Core: c, Now: time.Now} }

// Assertion is a signed client assertion and what it was made for.
type Assertion struct {
	Assertion string `json:"assertion"`
	ExpiresAt int64  `json:"expires_at"`
	Key       string `json:"key"`
	ClientID  string `json:"client_id"`
	Issuer    string `json:"issuer"` // the aud
	// AssertionType is the client_assertion_type to send with it.
	AssertionType string `json:"client_assertion_type"`
}

// AssertionType is RFC 7523's client_assertion_type for JWT assertions.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// ClientAssertion signs an assertion for the authorization server whose issuer identifier is
// issuer. key may be empty when the identity has one oauth-client key, issuer when the key has one.
func (m *Module) ClientAssertion(name, key, issuer string) (*Assertion, error) {
	id, _, err := m.Core.Identity(name)
	if err != nil {
		return nil, err
	}
	key, err = pickKey(id, key)
	if err != nil {
		return nil, err
	}
	cfg := id.OAuth[key]
	if cfg == nil || cfg.ClientID == "" {
		return nil, &InputError{Reason: fmt.Sprintf("key %s has no OAuth client_id (agentkey oauth set %s %s --client-id ID)", key, name, key)}
	}
	if issuer == "" {
		switch len(cfg.Issuers) {
		case 0:
			return nil, &InputError{Reason: fmt.Sprintf("key %s has no issuers (agentkey oauth set %s %s --issuer URL)", key, name, key)}
		case 1:
			issuer = cfg.Issuers[0]
		default:
			return nil, &InputError{Reason: fmt.Sprintf("key %s is registered with %d issuers; name one: %s", key, len(cfg.Issuers), strings.Join(cfg.Issuers, ", "))}
		}
	}
	lifetime := DefaultLifetime
	if cfg.MaxLifetime.Duration > 0 && cfg.MaxLifetime.Duration < lifetime {
		lifetime = cfg.MaxLifetime.Duration
	}
	now := m.Now()
	jti := make([]byte, 16)
	rand.Read(jti)
	exp := now.Add(lifetime).Unix()
	jws, err := m.Core.SignJWS(name, key, map[string]any{"typ": policy.TypClientAuth}, map[string]any{
		"iss": cfg.ClientID, "sub": cfg.ClientID, "aud": issuer,
		"iat": now.Unix(), "exp": exp, "jti": jose.B64.EncodeToString(jti),
	})
	if err != nil {
		return nil, err
	}
	return &Assertion{Assertion: jws, ExpiresAt: exp, Key: key, ClientID: cfg.ClientID, Issuer: issuer,
		AssertionType: AssertionType}, nil
}

// JWKS is the public JWK Set of the identity's oauth-client keys (all, or one), each with
// kid = its RFC 7638 thumbprint (the kid assertions carry), use = sig and alg: what a client
// registers as its jwks.
func (m *Module) JWKS(name, key string) (map[string]any, error) {
	id, _, err := m.Core.Identity(name)
	if err != nil {
		return nil, err
	}
	var names []string
	for n, k := range id.Keys {
		if k.Purpose == identity.PurposeOAuthClient && (key == "" || n == key) {
			names = append(names, n)
		}
	}
	if key != "" && len(names) == 0 {
		return nil, &InputError{Reason: fmt.Sprintf("identity %s has no oauth-client key %q", name, key)}
	}
	sort.Strings(names)
	keys := []any{}
	for _, n := range names {
		j, err := jose.JWKFrom(id.Keys[n].PublicJWK)
		if err != nil {
			return nil, err
		}
		m := j.AsMap()
		m["kid"], m["use"] = j.Thumbprint(), "sig"
		keys = append(keys, m)
	}
	return map[string]any{"keys": keys}, nil
}

func pickKey(id *identity.Identity, key string) (string, error) {
	if key != "" {
		k := id.Keys[key]
		if k == nil || k.Purpose != identity.PurposeOAuthClient {
			return "", &InputError{Reason: fmt.Sprintf("identity %s has no oauth-client key %q", id.Name, key)}
		}
		return key, nil
	}
	var found []string
	for n, k := range id.Keys {
		if k.Purpose == identity.PurposeOAuthClient {
			found = append(found, n)
		}
	}
	sort.Strings(found)
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", &InputError{Reason: fmt.Sprintf("identity %s has no oauth-client key (agentkey key create %s NAME --purpose oauth-client ...)", id.Name, id.Name)}
	}
	return "", &InputError{Reason: fmt.Sprintf("identity %s has several oauth-client keys; name one: %s", id.Name, strings.Join(found, ", "))}
}
