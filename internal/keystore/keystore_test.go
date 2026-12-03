package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateFileOpenSignDelete(t *testing.T) {
	for _, alg := range []string{AlgEd25519, AlgES256} {
		dir := t.TempDir()
		k, err := CreateFile(dir, "durable", alg)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(filepath.Join(dir, "durable.pem"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: key file mode %v (%v)", alg, st.Mode().Perm(), err)
		}
		if k.PublicJWK["alg"] != alg {
			t.Fatalf("public JWK alg %v, want %s", k.PublicJWK["alg"], alg)
		}
		s, err := Open(k.URI)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("naming jwt")
		switch pub := s.Public().(type) {
		case ed25519.PublicKey:
			sig, _ := s.Sign(rand.Reader, msg, crypto.Hash(0))
			if !ed25519.Verify(pub, msg, sig) {
				t.Fatal("Ed25519 signature does not verify")
			}
		case *ecdsa.PublicKey:
			d := sha256.Sum256(msg)
			sig, _ := s.Sign(rand.Reader, d[:], crypto.SHA256)
			if !ecdsa.VerifyASN1(pub, d[:], sig) {
				t.Fatal("ES256 signature does not verify")
			}
		}
		if _, err := CreateFile(dir, "durable", alg); err == nil {
			t.Fatal("CreateFile overwrote a key")
		}
		if err := Delete(k.URI); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(k.URI); err == nil {
			t.Fatal("deleted key still opens")
		}
	}
}

func TestAdoptFileMovesTheKey(t *testing.T) {
	src := t.TempDir()
	old, _ := CreateFile(src, "durable", AlgEd25519)
	srcPath := filepath.Join(src, "durable.pem")
	dst := t.TempDir()
	k, err := AdoptFile(srcPath, dst, "aauth-durable")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(srcPath); !os.IsNotExist(err) {
		t.Fatal("the source key file is still there")
	}
	if k.PublicJWK["x"] != old.PublicJWK["x"] {
		t.Fatal("adopted a different key")
	}
}

func TestUnknownStoreIsRefused(t *testing.T) {
	if _, err := Open("tpmkms:name=x"); err == nil {
		t.Fatal("opened a store that is not implemented")
	}
}
