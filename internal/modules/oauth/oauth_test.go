package oauth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5" // an independent JWT implementation, test-only
	"github.com/shashimalcse/agentkey/internal/core"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/keystore"
	"github.com/shashimalcse/agentkey/internal/policy"
)

const issuer = "https://as.example"

func setup(t *testing.T, keys map[string]*identity.OAuthClient) *Module {
	root := t.TempDir()
	id, err := identity.Create(root, "agent")
	if err != nil {
		t.Fatal(err)
	}
	id.OAuth = map[string]*identity.OAuthClient{}
	for name, cfg := range keys {
		k, err := keystore.CreateFile(id.Dir(), name, keystore.AlgES256)
		if err != nil {
			t.Fatal(err)
		}
		id.Keys[name] = &identity.Key{Purpose: identity.PurposeOAuthClient, URI: k.URI, Alg: k.Alg, Store: k.Store, PublicJWK: k.PublicJWK}
		if cfg != nil {
			id.OAuth[name] = cfg
		}
	}
	if err := id.Save(); err != nil {
		t.Fatal(err)
	}
	return New(core.New(root))
}

func publicKey(t *testing.T, m *Module, key string) any {
	jwks, err := m.JWKS("agent", key)
	if err != nil {
		t.Fatal(err)
	}
	j, err := jose.JWKFrom(jwks["keys"].([]any)[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := j.PublicKey()
	return pub
}

func TestAssertionVerifiesAsRFC7523(t *testing.T) {
	m := setup(t, map[string]*identity.OAuthClient{"gh": {ClientID: "agent-1", Issuers: []string{issuer}}})
	a, err := m.ClientAssertion("agent", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Key != "gh" || a.Issuer != issuer || a.ClientID != "agent-1" ||
		a.AssertionType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("assertion %+v", a)
	}
	var claims jwt.RegisteredClaims
	tok, err := jwt.ParseWithClaims(a.Assertion, &claims, func(tok *jwt.Token) (any, error) {
		return publicKey(t, m, "gh"), nil
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience(issuer), jwt.WithIssuer("agent-1"),
		jwt.WithSubject("agent-1"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !tok.Valid {
		t.Fatalf("golang-jwt rejects the assertion: %v", err)
	}
	if claims.ID == "" || claims.ExpiresAt.Sub(claims.IssuedAt.Time) != DefaultLifetime {
		t.Fatalf("jti %q, lifetime %s", claims.ID, claims.ExpiresAt.Sub(claims.IssuedAt.Time))
	}
	jwks, _ := m.JWKS("agent", "")
	kid := jwks["keys"].([]any)[0].(map[string]any)["kid"]
	if tok.Header["kid"] != kid || tok.Header["typ"] != "client-authentication+jwt" {
		t.Fatalf("header %v, JWKS kid %v", tok.Header, kid)
	}
	again, _ := m.ClientAssertion("agent", "gh", issuer)
	if again.Assertion == a.Assertion {
		t.Fatal("two assertions are identical (jti not fresh)")
	}
}

func TestShorterMaxLifetimeWins(t *testing.T) {
	m := setup(t, map[string]*identity.OAuthClient{"gh": {ClientID: "c", Issuers: []string{issuer},
		MaxLifetime: identity.Duration{Duration: 20 * time.Second}}})
	now := time.Unix(1_800_000_000, 0)
	m.Now, m.Core.Now = func() time.Time { return now }, func() time.Time { return now }
	a, err := m.ClientAssertion("agent", "", "")
	if err != nil || a.ExpiresAt != now.Add(20*time.Second).Unix() {
		t.Fatalf("%v %v", a, err)
	}
}

func TestChoosingKeysAndIssuers(t *testing.T) {
	m := setup(t, map[string]*identity.OAuthClient{
		"one":  {ClientID: "c1", Issuers: []string{issuer, "https://as2.example"}},
		"two":  {ClientID: "c2", Issuers: []string{issuer}},
		"bare": nil,
	})
	input := func(err error, want string) {
		t.Helper()
		var ie *InputError
		if !errors.As(err, &ie) || !strings.Contains(err.Error(), want) {
			t.Fatalf("err %v, want an input error mentioning %q", err, want)
		}
	}
	_, err := m.ClientAssertion("agent", "", "")
	input(err, "several oauth-client keys")
	_, err = m.ClientAssertion("agent", "one", "")
	input(err, "registered with 2 issuers")
	_, err = m.ClientAssertion("agent", "bare", "")
	input(err, "no OAuth client_id")
	_, err = m.ClientAssertion("agent", "nope", "")
	input(err, `no oauth-client key "nope"`)
	if _, err := m.ClientAssertion("agent", "one", "https://as2.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ClientAssertion("agent", "two", "https://as.example/token"); !policy.IsRefused(err) {
		t.Fatalf("a token endpoint as aud was not refused by policy: %v", err)
	}
	jwks, _ := m.JWKS("agent", "")
	if n := len(jwks["keys"].([]any)); n != 3 {
		t.Fatalf("JWKS has %d keys, want 3", n)
	}
}
