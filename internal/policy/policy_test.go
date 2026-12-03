package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/shashimalcse/agentkey/internal/httpsig"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
)

var now = time.Unix(1_800_000_000, 0)

func newJWK(t *testing.T) jose.JWK {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	j, err := jose.PublicJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// token is an agent token from the fixture's provider for its agent, bound to cnf.
func token(t *testing.T, cnf jose.JWK) string {
	return tokenFrom(t, cnf, "https://ap.example", "aauth:agent@ap.example")
}

func tokenFrom(t *testing.T, cnf jose.JWK, iss, sub string) string {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	tok, err := jose.Sign(k, map[string]any{}, map[string]any{"iss": iss, "sub": sub, "cnf": map[string]any{"jwk": cnf.AsMap()}})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type fixture struct {
	id               *identity.Identity
	durable, eph     jose.JWK
	oauthKey, dpopKy jose.JWK
}

func setup(t *testing.T) fixture {
	f := fixture{durable: newJWK(t), eph: newJWK(t), oauthKey: newJWK(t), dpopKy: newJWK(t)}
	f.id = &identity.Identity{Name: "agent",
		AAuth: &identity.AAuth{Provider: "https://ap.example", Agent: "aauth:agent@ap.example", DurableKey: "durable",
			Servers: []string{"https://notes.example/mcp"}},
		OAuth: map[string]*identity.OAuthClient{"gh": {ClientID: "agent-1", Issuers: []string{"https://as.example"}},
			"legacy": {ClientID: "agent-1", Audiences: []string{"https://as.example/token"}}},
		DPoP: map[string]*identity.DPoP{"dp": {Origins: []string{"https://api.example"}}},
	}
	return f
}

func (f fixture) signing(purpose, keyName string, j jose.JWK) Signing {
	return Signing{Identity: f.id, KeyName: keyName, Purpose: purpose, JWK: j, Now: now,
		Held: func(p string) []jose.JWK {
			if p == identity.PurposeAAuthEphemeral {
				return []jose.JWK{f.eph}
			}
			return nil
		}}
}

func refused(t *testing.T, err error, want string) {
	t.Helper()
	if !IsRefused(err) {
		t.Fatalf("not refused (err %v), want a refusal mentioning %q", err, want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal %q does not mention %q", err, want)
	}
}

func naming(f fixture, cnf jose.JWK, mutate func(map[string]any)) map[string]any {
	c := map[string]any{"iss": f.durable.JKTURN(), "iat": float64(now.Unix()), "exp": float64(now.Add(5 * time.Minute).Unix()),
		"cnf": map[string]any{"jwk": cnf.AsMap()}, "jti": "0123456789abcdef"}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestNamingJWT(t *testing.T) {
	f := setup(t)
	s := f.signing(identity.PurposeAAuthDurable, "durable", f.durable)
	typ := map[string]any{"typ": TypNaming}
	h, err := JWS(s, typ, naming(f, f.eph, nil))
	if err != nil {
		t.Fatal(err)
	}
	if j, _ := jose.JWKFrom(h["jwk"]); !j.Same(f.durable) {
		t.Fatal("the header does not carry the durable key")
	}
	_, err = JWS(s, typ, naming(f, newJWK(t), nil))
	refused(t, err, "aauth-ephemeral key that identity agent holds")
	_, err = JWS(s, map[string]any{"typ": "JWT"}, naming(f, f.eph, nil))
	refused(t, err, "naming JWTs")
	_, err = JWS(s, typ, naming(f, f.eph, func(c map[string]any) { c["iss"] = newJWK(t).JKTURN() }))
	refused(t, err, "iss must be this key's")
	_, err = JWS(s, typ, naming(f, f.eph, func(c map[string]any) { c["exp"] = float64(now.Add(time.Hour).Unix()) }))
	refused(t, err, "at most")
	_, err = JWS(s, typ, naming(f, f.eph, func(c map[string]any) { c["iat"] = float64(now.Add(-time.Hour).Unix()) }))
	refused(t, err, "iat must be now")
	_, err = JWS(s, typ, naming(f, f.eph, func(c map[string]any) { c["sub"] = "x" }))
	refused(t, err, `claim "sub"`)
	_, err = JWS(s, map[string]any{"typ": TypNaming, "kid": "x"}, naming(f, f.eph, nil))
	refused(t, err, `header parameter "kid"`)
}

func TestDurableKeyHTTP(t *testing.T) {
	f := setup(t)
	s := f.signing(identity.PurposeAAuthDurable, "durable", f.durable)
	ok := HTTP{Message: httpsig.Message{Method: "POST", URL: "https://ap.example/ap/token"}, Scheme: httpsig.SchemeHWK}
	if err := HTTPMessage(s, ok); err != nil {
		t.Fatal(err)
	}
	refused(t, HTTPMessage(s, HTTP{Message: httpsig.Message{Method: "POST", URL: "https://evil.example/ap/token"}, Scheme: httpsig.SchemeHWK}), "signs only POST")
	refused(t, HTTPMessage(s, HTTP{Message: ok.Message, Scheme: httpsig.SchemeJWT, JWT: token(t, f.durable)}), "only with hwk")
}

func TestEphemeralKeyHTTP(t *testing.T) {
	f := setup(t)
	s := f.signing(identity.PurposeAAuthEphemeral, "eph", f.eph)
	msg := httpsig.Message{Method: "POST", URL: "https://notes.example/mcp/x"}
	if err := HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeJWT, JWT: token(t, f.eph)}); err != nil {
		t.Fatal(err)
	}
	refused(t, HTTPMessage(s, HTTP{Message: httpsig.Message{Method: "POST", URL: "https://evil.example/mcp"},
		Scheme: httpsig.SchemeJWT, JWT: token(t, f.eph)}), "not one of identity agent's AAuth servers")
	refused(t, HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeJWT, JWT: token(t, newJWK(t))}), "not bound to this key")
	// Another provider's token naming this key, under another agent (formal/aauth.spthy).
	refused(t, HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeJWT,
		JWT: tokenFrom(t, f.eph, "https://evil.example", "aauth:x@evil.example")}), "is not identity agent's provider")
	refused(t, HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeJWT,
		JWT: tokenFrom(t, f.eph, "https://ap.example", "aauth:other@ap.example")}), "is not identity agent's agent")
	if err := HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeJWT, JWT: tokenFrom(t, f.eph, "https://ap.example/", "aauth:agent@ap.example")}); err != nil {
		t.Fatalf("a trailing slash on iss: %v", err)
	}

	refresh := httpsig.Message{Method: "POST", URL: "https://ap.example/ap/refresh"}
	_, durableKey, _ := ed25519.GenerateKey(rand.Reader)
	namingFor := func(j jose.JWK) string {
		tok, _ := jose.Sign(durableKey, map[string]any{"typ": TypNaming}, map[string]any{"cnf": map[string]any{"jwk": j.AsMap()}})
		return tok
	}
	if err := HTTPMessage(s, HTTP{Message: refresh, Scheme: httpsig.SchemeJKTJWT, JWT: namingFor(f.eph)}); err != nil {
		t.Fatal(err)
	}
	refused(t, HTTPMessage(s, HTTP{Message: refresh, Scheme: httpsig.SchemeJKTJWT, JWT: namingFor(newJWK(t))}), "does not name this key")
	refused(t, HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeJKTJWT, JWT: namingFor(f.eph)}), "go only to POST")
	refused(t, HTTPMessage(s, HTTP{Message: msg, Scheme: httpsig.SchemeHWK}), "jwt or jkt-jwt")
}

func assertion(mutate func(map[string]any)) map[string]any {
	c := map[string]any{"iss": "agent-1", "sub": "agent-1", "aud": "https://as.example",
		"iat": float64(now.Unix()), "exp": float64(now.Add(2 * time.Minute).Unix()), "jti": "0123456789abcdef"}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestClientAssertion(t *testing.T) {
	f := setup(t)
	s := f.signing(identity.PurposeOAuthClient, "gh", f.oauthKey)
	h, err := JWS(s, nil, assertion(nil))
	if err != nil {
		t.Fatal(err)
	}
	if h["kid"] != f.oauthKey.Thumbprint() || h["typ"] != TypClientAuth {
		t.Fatalf("header %v", h)
	}
	if _, err := JWS(s, map[string]any{"typ": TypClientAuth}, assertion(nil)); err != nil {
		t.Fatal(err)
	}
	_, err = JWS(s, map[string]any{"typ": "JWT"}, assertion(nil))
	refused(t, err, "typ is client-authentication+jwt")
	// RFC 10070: the issuer, alone. Not another server's issuer, not the token endpoint, not an array.
	_, err = JWS(s, nil, assertion(func(c map[string]any) { c["aud"] = "https://evil.example" }))
	refused(t, err, "is not an issuer of client agent-1")
	_, err = JWS(s, nil, assertion(func(c map[string]any) { c["aud"] = "https://as.example/token" }))
	refused(t, err, "is not an issuer of client agent-1")
	_, err = JWS(s, nil, assertion(func(c map[string]any) { c["aud"] = []any{"https://as.example"} }))
	refused(t, err, "single issuer identifier")
	_, err = JWS(s, nil, assertion(func(c map[string]any) { delete(c, "aud") }))
	refused(t, err, "single issuer identifier")
	// A key configured before RFC 10070 (audiences only) signs nothing.
	_, err = JWS(f.signing(identity.PurposeOAuthClient, "legacy", f.oauthKey), nil,
		assertion(func(c map[string]any) { c["aud"] = "https://as.example/token" }))
	refused(t, err, "has no issuers")
	_, err = JWS(s, nil, assertion(func(c map[string]any) { c["iss"] = "someone-else" }))
	refused(t, err, "client_id")
	_, err = JWS(s, nil, assertion(func(c map[string]any) { c["exp"] = float64(now.Add(time.Hour).Unix()) }))
	refused(t, err, "exp must be in the next 5m0s")
	_, err = JWS(s, nil, assertion(func(c map[string]any) { delete(c, "jti") }))
	refused(t, err, "jti")
	_, err = JWS(f.signing(identity.PurposeOAuthClient, "unconfigured", f.oauthKey), nil, assertion(nil))
	refused(t, err, "no OAuth client config")
	refused(t, HTTPMessage(s, HTTP{Message: httpsig.Message{Method: "GET", URL: "https://as.example/"}, Scheme: httpsig.SchemeHWK}), "does not sign HTTP")
}

func proof(mutate func(map[string]any)) map[string]any {
	c := map[string]any{"htm": "POST", "htu": "https://api.example/v1/things", "iat": float64(now.Unix()), "jti": "0123456789abcdef"}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestDPoPProof(t *testing.T) {
	f := setup(t)
	s := f.signing(identity.PurposeDPoP, "dp", f.dpopKy)
	typ := map[string]any{"typ": TypDPoP}
	h, err := JWS(s, typ, proof(func(c map[string]any) { c["ath"] = "abc"; c["nonce"] = "n" }))
	if err != nil {
		t.Fatal(err)
	}
	if j, _ := jose.JWKFrom(h["jwk"]); !j.Same(f.dpopKy) {
		t.Fatal("the proof header does not carry the key")
	}
	_, err = JWS(s, typ, proof(func(c map[string]any) { c["htu"] = "https://evil.example/x" }))
	refused(t, err, "origin https://evil.example is not allowed")
	_, err = JWS(s, typ, proof(func(c map[string]any) { c["htu"] = "https://api.example/x?y=1" }))
	refused(t, err, "without query")
	_, err = JWS(s, map[string]any{"typ": "JWT"}, proof(nil))
	refused(t, err, "dpop+jwt")
	_, err = JWS(s, map[string]any{"typ": TypDPoP, "jwk": newJWK(t).AsMap()}, proof(nil))
	refused(t, err, "header jwk must be this key")
	_, err = JWS(s, typ, proof(func(c map[string]any) { c["iat"] = float64(now.Add(-time.Hour).Unix()) }))
	refused(t, err, "iat must be now")
	_, err = JWS(s, typ, proof(func(c map[string]any) { c["exp"] = float64(now.Unix()) }))
	refused(t, err, `claim "exp"`)
}

func TestRawAndUnknownPurposes(t *testing.T) {
	f := setup(t)
	if _, err := JWS(f.signing(identity.PurposeRaw, "r", newJWK(t)), map[string]any{"x": 1}, map[string]any{"any": true}); err != nil {
		t.Fatal(err)
	}
	_, err := JWS(f.signing(identity.PurposeAAuthEphemeral, "eph", f.eph), nil, nil)
	refused(t, err, "does not sign JWS")
}
