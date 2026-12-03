package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateLoadSaveRoundTrip(t *testing.T) {
	root := t.TempDir()
	id, err := Create(root, "hermes")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(id.Dir()); st.Mode().Perm() != 0o700 {
		t.Fatalf("identity dir mode %v, want 0700", st.Mode().Perm())
	}
	id.Keys["k"] = &Key{Purpose: PurposeAAuthDurable, URI: "softkms:path=/x", Alg: "Ed25519",
		PublicJWK: map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "abc"}}
	id.AAuth = &AAuth{Provider: "https://ap.example", Agent: "aauth:hermes@ap.example", DurableKey: "k",
		Servers: []string{"https://notes.example/mcp"}}
	if err := id.Save(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(id.Dir(), "identity.toml")); st.Mode().Perm() != 0o600 {
		t.Fatalf("identity.toml mode %v, want 0600", st.Mode().Perm())
	}
	got, err := Load(root, "hermes")
	if err != nil {
		t.Fatal(err)
	}
	if got.AAuth.Agent != "aauth:hermes@ap.example" || got.Keys["k"].PublicJWK["x"] != "abc" || got.AAuth.Servers[0] != "https://notes.example/mcp" {
		t.Fatalf("round trip lost data: %+v %+v", got.AAuth, got.Keys["k"])
	}
	if _, err := Create(root, "hermes"); err == nil {
		t.Fatal("Create replaced an existing identity")
	}
	names, _ := List(root)
	if len(names) != 1 || names[0] != "hermes" {
		t.Fatalf("List = %v", names)
	}
}

func TestNamesAreValidated(t *testing.T) {
	for _, bad := range []string{"", "Hermes", "../x", "a/b", "a b", "-x"} {
		if _, err := Create(t.TempDir(), bad); err == nil {
			t.Errorf("Create(%q) accepted", bad)
		}
	}
	if _, err := Load(t.TempDir(), "missing"); err == nil {
		t.Error("Load of a missing identity succeeded")
	}
}

func TestClientTokensAreHashedAndRevocable(t *testing.T) {
	id, _ := Create(t.TempDir(), "hermes")
	tok, err := id.Grant("hermes-plugin", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(id.Dir(), "clients.json"))
	if strings.Contains(string(raw), tok) {
		t.Fatal("clients.json holds the token itself")
	}
	clients, _ := id.Clients()
	if ClientFor(clients, tok) != "hermes-plugin" || ClientFor(clients, tok+"x") != "" || ClientFor(clients, "") != "" {
		t.Fatal("token lookup is wrong")
	}
	again, _ := id.Grant("hermes-plugin", nil) // re-grant replaces the old token
	clients, _ = id.Clients()
	if ClientFor(clients, tok) != "" || ClientFor(clients, again) != "hermes-plugin" {
		t.Fatal("re-grant did not replace the token")
	}
	if ok, _ := id.Revoke("hermes-plugin"); !ok {
		t.Fatal("revoke failed")
	}
	clients, _ = id.Clients()
	if ClientFor(clients, again) != "" {
		t.Fatal("revoked token still accepted")
	}
}

func TestScopes(t *testing.T) {
	id, _ := Create(t.TempDir(), "agent")
	if _, err := id.Grant("c", []string{"bogus"}); err == nil {
		t.Fatal("accepted an unknown scope")
	}
	tok, _ := id.Grant("c", []string{ScopeKeys, ScopeDPoP})
	clients, _ := id.Clients()
	c := clients[ClientFor(clients, tok)]
	if !c.Has(ScopeKeys) || !c.Has(ScopeDPoP) || c.Has(ScopeAAuth) {
		t.Fatalf("scopes %v", c.Scopes)
	}
	if !(Client{}).Has(ScopeAAuth) || (Client{}).Has(ScopeKeys) {
		t.Fatal("a client without scopes should have aauth only")
	}
}

func TestValidateIssuer(t *testing.T) {
	for _, ok := range []string{"https://as.example", "https://as.example/tenant/1", "http://localhost:3000", "http://127.0.0.1:8080/realms/x"} {
		if err := ValidateIssuer(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "as.example", "http://as.example", "https://as.example?x=1", "https://as.example?",
		"https://as.example#f", "https://user@as.example", "ftp://as.example"} {
		if err := ValidateIssuer(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
