package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shashimalcse/agentkey/internal/jose"
)

// TestMain lets the test binary act as a fake agentkey-se (AGENTKEY_FAKE_SE=1): the same
// protocol, with a software P-256 key in the handle file, so the store is tested on any machine.
func TestMain(m *testing.M) {
	if os.Getenv("AGENTKEY_FAKE_SE") == "1" {
		os.Exit(fakeHelper(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeHelper(args []string) int {
	out := json.NewEncoder(os.Stdout)
	fail := func(code, msg string) int { out.Encode(map[string]string{"error": msg, "code": code}); return 1 }
	opt := func(name string) string {
		for i, a := range args {
			if a == name && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	load := func() (*ecdsa.PrivateKey, error) {
		data, err := os.ReadFile(opt("--key"))
		if err != nil {
			return nil, err
		}
		b, _ := pem.Decode(data)
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, err
		}
		return k.(*ecdsa.PrivateKey), nil
	}
	jwk := func(k *ecdsa.PrivateKey) map[string]any { j, _ := jose.PublicJWK(k.Public()); return j.AsMap() }
	switch args[0] {
	case "info":
		out.Encode(map[string]any{"available": true, "platform": "fake", "algorithms": []string{"ES256"}})
	case "create":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		f, err := os.OpenFile(opt("--out"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail("exists", err.Error())
		}
		pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
		f.Close()
		out.Encode(map[string]any{"public_jwk": jwk(k)})
	case "public":
		k, err := load()
		if err != nil {
			return fail("not_found", err.Error())
		}
		out.Encode(map[string]any{"public_jwk": jwk(k)})
	case "sign":
		k, err := load()
		if err != nil {
			return fail("not_found", err.Error())
		}
		in, _ := io.ReadAll(os.Stdin)
		digest, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(in)))
		if err != nil || len(digest) != 32 {
			return fail("bad_input", "digest")
		}
		sig, _ := ecdsa.SignASN1(rand.Reader, k, digest)
		out.Encode(map[string]string{"signature": base64.StdEncoding.EncodeToString(sig)})
	default:
		return fail("usage", fmt.Sprint(args))
	}
	return 0
}

func useFakeHelper(t *testing.T) {
	self, _ := os.Executable()
	t.Setenv("AGENTKEY_SE", self)
	t.Setenv("AGENTKEY_FAKE_SE", "1")
}

func exerciseSE(t *testing.T) {
	if ok, why := SEAvailable(); !ok {
		t.Fatalf("not available: %s", why)
	}
	dir := t.TempDir()
	k, err := CreateSE(dir, "durable", false)
	if err != nil {
		t.Fatal(err)
	}
	if k.Store != StoreSecureEnclave || !k.Hardware || k.Alg != AlgES256 || !strings.HasPrefix(k.URI, "agentkey-se:path=") {
		t.Fatalf("created %+v", k)
	}
	if st, _ := os.Stat(filepath.Join(dir, "durable.se")); st.Mode().Perm() != 0o600 {
		t.Fatalf("handle mode %v", st.Mode().Perm())
	}
	s, err := Open(k.URI)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("naming jwt"))
	sig, err := s.Sign(rand.Reader, d[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), d[:], sig) {
		t.Fatal("the signature does not verify")
	}
	raw, err := jose.SignRaw(s, []byte("jws input"))
	if err != nil || !jose.VerifyRaw(s.Public(), []byte("jws input"), raw) {
		t.Fatalf("JOSE signature through the helper: %v", err)
	}
	if _, err := s.Sign(rand.Reader, []byte("short"), crypto.SHA256); err == nil {
		t.Fatal("signed something that is not a SHA-256 digest")
	}
	if _, err := CreateSE(dir, "durable", false); err == nil {
		t.Fatal("CreateSE overwrote a handle")
	}
	if err := Delete(k.URI); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(k.URI); err == nil {
		t.Fatal("a deleted key still opens")
	}
}

func TestSecureEnclaveStoreWithAFakeHelper(t *testing.T) {
	useFakeHelper(t)
	exerciseSE(t)
}

// Opt-in: uses this Mac's real Secure Enclave (make test-se).
func TestSecureEnclaveStoreForReal(t *testing.T) {
	if os.Getenv("AGENTKEY_TEST_SE") != "1" {
		t.Skip("set AGENTKEY_TEST_SE=1 (make test-se) to use the real Secure Enclave")
	}
	exerciseSE(t)
}

func TestNoHelper(t *testing.T) {
	t.Setenv("AGENTKEY_SE", filepath.Join(t.TempDir(), "missing"))
	if ok, _ := SEAvailable(); ok {
		t.Fatal("available without a helper")
	}
}
