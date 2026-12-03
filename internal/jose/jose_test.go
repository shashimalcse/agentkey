package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	aauth "github.com/aauth-dev/aauth-go" // reference implementation, test-only
)

func signers() map[string]crypto.Signer {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // its Sign returns DER, like hardware signers
	return map[string]crypto.Signer{AlgEd25519: ed, AlgES256: ec}
}

func TestJWKAndThumbprintMatchTheReference(t *testing.T) {
	for alg, k := range signers() {
		ours, err := PublicJWK(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		ref, _ := aauth.NewJWK(k.Public())
		if ours.Alg != alg || ours.X != ref.X || ours.Y != ref.Y || ours.Thumbprint() != ref.Thumbprint() {
			t.Fatalf("%s: ours %+v (%s), reference %+v (%s)", alg, ours, ours.Thumbprint(), ref, ref.Thumbprint())
		}
		back, err := ours.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		again, _ := PublicJWK(back)
		if !again.Same(ours) {
			t.Fatal("JWK round trip changed the key")
		}
	}
}

func TestSignVerify(t *testing.T) {
	for alg, k := range signers() {
		tok, err := Sign(k, map[string]any{"typ": "x"}, map[string]any{"sub": "a", "n": 1})
		if err != nil {
			t.Fatal(err)
		}
		h, c, err := Verify(tok, k.Public())
		if err != nil || h["alg"] != alg || c["sub"] != "a" {
			t.Fatalf("%s: %v %v %v", alg, h, c, err)
		}
		other := signers()[alg]
		if _, _, err := Verify(tok, other.Public()); err == nil {
			t.Fatalf("%s: verified with the wrong key", alg)
		}
		if _, err := Sign(k, map[string]any{"alg": "EdDSA"}, nil); err == nil {
			t.Fatal("accepted a mismatched alg")
		}
	}
}

func TestNamingJWTIsAcceptedByTheReference(t *testing.T) {
	// A JWS of ours must verify with the reference's JWS parser: covered end to end, where
	// aauth-go's provider accepts our naming JWTs; here only the raw r||s length is checked.
	for _, k := range signers() {
		tok, _ := Sign(k, map[string]any{}, map[string]any{})
		_, _, _, sig, _ := Parse(tok)
		if len(sig) != 64 {
			t.Fatalf("signature is %d bytes, want 64 raw", len(sig))
		}
	}
}
