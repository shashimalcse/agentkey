package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/keystore"
	"github.com/shashimalcse/agentkey/internal/policy"
)

func TestMemoryKeys(t *testing.T) {
	root := t.TempDir()
	if _, err := identity.Create(root, "agent"); err != nil {
		t.Fatal(err)
	}
	c := New(root)
	if _, err := c.CreateMemoryKey("agent", identity.PurposeOAuthClient); !policy.IsRefused(err) {
		t.Fatalf("created a non-ephemeral memory key: %v", err)
	}
	for i := 0; i < MaxMemoryKeys+3; i++ {
		if _, err := c.CreateMemoryKey("agent", identity.PurposeAAuthEphemeral); err != nil {
			t.Fatal(err)
		}
	}
	keys, _ := c.Keys("agent")
	if len(keys) != MaxMemoryKeys {
		t.Fatalf("%d memory keys, want the cap %d", len(keys), MaxMemoryKeys)
	}
	if _, err := c.CreateMemoryKey("nobody", identity.PurposeAAuthEphemeral); err == nil {
		t.Fatal("created a key for a missing identity")
	}
}

func TestSwappedKeyFileIsRefused(t *testing.T) {
	root := t.TempDir()
	id, _ := identity.Create(root, "agent")
	k, _ := keystore.CreateFile(id.Dir(), "raw", keystore.AlgEd25519)
	id.Keys["raw"] = &identity.Key{Purpose: identity.PurposeRaw, URI: k.URI, Alg: k.Alg, Store: k.Store, PublicJWK: k.PublicJWK}
	id.Save()
	c := New(root)
	if _, err := c.SignJWS("agent", "raw", nil, map[string]any{"a": 1}); err != nil {
		t.Fatal(err)
	}
	// Replace the key file behind identity.toml's back.
	path := filepath.Join(id.Dir(), "raw.pem")
	os.Remove(path)
	keystore.CreateFile(id.Dir(), "raw", keystore.AlgEd25519)
	os.Chtimes(filepath.Join(id.Dir(), "identity.toml"), timeNow(), timeNow()) // force a reload
	if _, err := New(root).SignJWS("agent", "raw", nil, map[string]any{"a": 1}); err == nil {
		t.Fatal("signed with a key that is not the one identity.toml records")
	}
}

func timeNow() (t time.Time) { return time.Now() }
