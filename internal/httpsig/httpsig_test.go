package httpsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/yaronf/httpsign" // an independent RFC 9421 implementation, test-only
)

func keys(t *testing.T) map[string]crypto.Signer {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return map[string]crypto.Signer{"Ed25519": ed, "ES256": ec}
}

// verify checks our headers with yaronf/httpsign, requiring exactly the components we covered.
func verify(t *testing.T, key crypto.Signer, m Message, out map[string]string, components []string) {
	t.Helper()
	req, _ := http.NewRequest(m.Method, m.URL, bytes.NewReader(m.Body))
	for k, v := range m.Headers {
		req.Header.Set(k, v)
	}
	for k, v := range out {
		req.Header.Set(k, v)
	}
	cfg := httpsign.NewVerifyConfig().SetNotOlderThan(time.Minute)
	var v *httpsign.Verifier
	var err error
	switch k := key.Public().(type) {
	case ed25519.PublicKey:
		v, err = httpsign.NewEd25519Verifier(k, cfg, httpsign.Headers(components...))
	case *ecdsa.PublicKey:
		v, err = httpsign.NewP256Verifier(*k, cfg, httpsign.Headers(components...))
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := httpsign.VerifyRequest(Label, *v, req); err != nil {
		t.Fatalf("httpsign rejects our signature: %v\nSignature-Input: %s", err, out[HeaderSignatureInput])
	}
}

func TestSignVerifiesWithAnIndependentImplementation(t *testing.T) {
	for alg, key := range keys(t) {
		t.Run(alg, func(t *testing.T) {
			body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
			m := Message{Method: "POST", URL: "https://Notes.Example:8443/mcp/x?a=1&b=2",
				Headers: map[string]string{"Content-Type": "application/json", "Mcp-Session-Id": " s1 ",
					"Signature": "stale", "Content-Digest": "forged"}, Body: body}
			sk, _ := SignatureKeyJWT(SchemeJWT, "a.b.c")
			out, err := Sign(key, m, sk, []string{"mcp-session-id"}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"@method", "@authority", "@path", "signature-key", "content-digest", "content-type", "@query", "mcp-session-id"}
			if !strings.Contains(out[HeaderSignatureInput], `("@method" "@authority" "@path" "signature-key" "content-digest" "content-type" "@query" "mcp-session-id");created=`) {
				t.Fatalf("Signature-Input = %s", out[HeaderSignatureInput])
			}
			if out[HeaderContentDigest] != ContentDigest(body) {
				t.Fatal("caller's Content-Digest was kept")
			}
			delete(m.Headers, "Signature")
			delete(m.Headers, "Content-Digest")
			verify(t, key, m, out, want)
		})
	}
}

func TestSignWithoutBodyAndAnExplicitPort(t *testing.T) {
	for alg, key := range keys(t) {
		t.Run(alg, func(t *testing.T) {
			m := Message{Method: "GET", URL: "https://notes.example:443/", Headers: map[string]string{"Content-Type": "application/json"}}
			out, err := Sign(key, m, SignatureKeyHWK(mustJWK(t, key)), nil, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := out[HeaderContentDigest]; ok || strings.Contains(out[HeaderSignatureInput], "content-type") {
				t.Fatalf("bodiless request covered body components: %v", out)
			}
			verify(t, key, m, out, []string{"@method", "@authority", "@path", "signature-key"})
		})
	}
}

func TestBaseIsExact(t *testing.T) {
	m := Message{Method: "POST", URL: "https://Example.COM/a%20b?x=1", Body: []byte("{}"),
		Headers: map[string]string{"Content-Type": " application/json ", "Signature-Key": `sig=jwt;jwt="t"`,
			"Content-Digest": ContentDigest([]byte("{}"))}}
	c := Covered(m, nil)
	base, err := Base(m, c, Params(c, 1700000000))
	if err != nil {
		t.Fatal(err)
	}
	want := `"@method": POST
"@authority": Example.COM
"@path": /a%20b
"signature-key": sig=jwt;jwt="t"
"content-digest": sha-256=:RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=:
"content-type": application/json
"@query": ?x=1
"@signature-params": ("@method" "@authority" "@path" "signature-key" "content-digest" "content-type" "@query");created=1700000000`
	if base != want {
		t.Fatalf("base:\n%s\nwant:\n%s", base, want)
	}
}

func TestMissingCoveredHeaderIsAnError(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Sign(ed, Message{Method: "GET", URL: "https://x.example/"}, `sig=jwt;jwt="t"`, []string{"mcp-session-id"}, time.Now()); err == nil {
		t.Fatal("signed a component the request does not have")
	}
}

func TestParseSignatureKey(t *testing.T) {
	scheme, p, err := ParseSignatureKey(`sig=jkt-jwt;jwt="a.b.c"`)
	if err != nil || scheme != "jkt-jwt" || p["jwt"] != "a.b.c" {
		t.Fatalf("%s %v %v", scheme, p, err)
	}
	if _, _, err := ParseSignatureKey(`other=jwt;jwt="x"`); err == nil {
		t.Fatal("accepted a member for another label")
	}
}

func mustJWK(t *testing.T, k crypto.Signer) jose.JWK {
	j, err := jose.PublicJWK(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return j
}
