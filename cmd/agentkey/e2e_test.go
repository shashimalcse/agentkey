package main

// End to end, in-process, for Ed25519 and ES256 durable keys: aauth-go's own agent provider and
// resource guard (test-only: an independent AAuth implementation), the agentkey CLI, and the
// daemon's API over a real unix socket.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	aauthgo "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
	"github.com/shashimalcse/agentkey/internal/core"
	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/modules/aauth"
	"github.com/shashimalcse/agentkey/internal/modules/oauth"
	"github.com/shashimalcse/agentkey/internal/paths"
	"github.com/shashimalcse/agentkey/internal/server"
)

type testRegistrar struct {
	mu       sync.Mutex
	code     string
	enrolled map[string]string
}

func (r *testRegistrar) AuthorizeIssue(_ context.Context, _ *http.Request, req *agentprovider.IssueRequest) (*agentprovider.Registration, error) {
	var body struct {
		Code string `json:"enroll_code"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if body.Code != r.code || r.code == "" {
		return nil, errors.New("wrong or used code")
	}
	r.code = ""
	r.enrolled[agentprovider.JKTURN(req.Key)] = body.Name
	return &agentprovider.Registration{Name: body.Name}, nil
}

func (r *testRegistrar) AuthorizeRefresh(_ context.Context, req *agentprovider.RefreshRequest) (*agentprovider.Registration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	name, ok := r.enrolled[req.DurableID]
	if !ok {
		return nil, errors.New("not enrolled")
	}
	return &agentprovider.Registration{Name: name}, nil
}

func (r *testRegistrar) AuthorizeSubagent(context.Context, *agentprovider.SubagentRequest) (*agentprovider.SubagentGrant, error) {
	return nil, errors.New("no sub-agents")
}

type world struct {
	t        *testing.T
	reg      *testRegistrar
	home     string
	provider *httptest.Server
	resource *httptest.Server
	api      *http.Client
}

func newWorld(t *testing.T) *world {
	home, err := os.MkdirTemp("/tmp", "ak") // short: unix socket paths are limited to 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("AGENTKEY_HOME", home)
	w := &world{t: t, home: home}

	pmux := http.NewServeMux()
	w.provider = httptest.NewServer(pmux)
	t.Cleanup(w.provider.Close)
	apKey, _ := aauthgo.GenerateKey(aauthgo.AlgEd25519)
	w.reg = &testRegistrar{code: "c0de", enrolled: map[string]string{}}
	ap, err := agentprovider.New(agentprovider.Config{Issuer: w.provider.URL, Key: apKey, Registrar: w.reg})
	if err != nil {
		t.Fatal(err)
	}
	ap.Register(pmux)

	rmux := http.NewServeMux()
	w.resource = httptest.NewTLSServer(rmux)
	t.Cleanup(w.resource.Close)
	guard, err := aauthgo.NewResourceGuard(aauthgo.ResourceGuardConfig{Resource: w.resource.URL, Verify: aauthgo.TokenVerifyOptions{
		Resolver: aauthgo.NewJWKSResolver(http.DefaultClient), InsecureSkipIdentifierCheck: true}})
	if err != nil {
		t.Fatal(err)
	}
	rmux.Handle("/mcp", guard.Require(aauthgo.Access{Level: aauthgo.AccessAgent}, http.HandlerFunc(
		func(rw http.ResponseWriter, _ *http.Request) { rw.Write([]byte("verified")) })))

	l, err := server.Listen(paths.Socket(home))
	if err != nil {
		t.Fatal(err)
	}
	cr := core.New(paths.Identities(home))
	hs := &http.Server{Handler: (&server.Server{Core: cr, AAuth: aauth.New(cr), OAuth: oauth.New(cr), AdminToken: "admin-secret"}).Handler(),
		ConnContext: server.ConnContext}
	go hs.Serve(l)
	t.Cleanup(func() { hs.Close() })
	w.api = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", paths.Socket(home))
	}}}
	return w
}

func (w *world) cmd(args ...string) string {
	w.t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		w.t.Fatalf("agentkey %s: %v\n%s", strings.Join(args, " "), err, out.String())
	}
	return out.String()
}

func (w *world) grant(id, client string, scopes ...string) string {
	args := []string{"grant", id, "--client", client, "--out", filepath.Join(w.home, client+".token")}
	for _, s := range scopes {
		args = append(args, "--scope", s)
	}
	w.cmd(args...)
	tok, _ := os.ReadFile(filepath.Join(w.home, client+".token"))
	return string(tok)
}

func (w *world) call(method, path, token string, body any) (int, map[string]any) {
	w.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, "http://agentkeyd"+path, &buf)
	req.Header.Set("Authorization", "AgentKey "+token)
	res, err := w.api.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	json.NewDecoder(res.Body).Decode(&m)
	return res.StatusCode, m
}

// send sends a request with signature headers to url and returns the status.
func send(t *testing.T, client *http.Client, method, url string, body []byte, headers map[string]string, signed map[string]any) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for k, v := range signed {
		req.Header.Set(k, v.(string))
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

var payload = []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}`)
var jsonCT = map[string]string{"Content-Type": "application/json"}

// stores to test: files always; the real Secure Enclave with AGENTKEY_TEST_SE=1 (make test-se).
func stores() []struct{ name, store, alg string } {
	s := []struct{ name, store, alg string }{{"file-Ed25519", "file", "Ed25519"}, {"file-ES256", "file", "ES256"}}
	if os.Getenv("AGENTKEY_TEST_SE") == "1" {
		s = append(s, struct{ name, store, alg string }{"secure-enclave", "secure-enclave", "ES256"})
	}
	return s
}

func TestEndToEnd(t *testing.T) {
	for _, c := range stores() {
		t.Run(c.name, func(t *testing.T) { endToEnd(t, c.alg, c.store) })
	}
}

func endToEnd(t *testing.T, alg, store string) {
	w := newWorld(t)
	mcp := w.resource.URL + "/mcp"
	if out := w.cmd("aauth", "enroll", "agent", "--provider", w.provider.URL, "--code", "c0de", "--alg", alg, "--store", store); !strings.Contains(out, "aauth:agent@") {
		t.Fatalf("enroll: %s", out)
	}
	var tmp bytes.Buffer
	if err := run([]string{"aauth", "enroll", "agent", "--provider", w.provider.URL, "--code", "x"}, &tmp); err == nil {
		t.Fatal("a second enrollment of the same identity was allowed")
	}
	w.cmd("aauth", "servers", "agent", "add", mcp)
	agentTok := w.grant("agent", "agent")     // scope aauth (default)
	libTok := w.grant("agent", "lib", "keys") // the core only
	signReq := map[string]any{"method": "POST", "url": mcp, "headers": jsonCT, "body": payload}

	// --- the AAuth module --------------------------------------------------------------------------
	if code, _ := w.call("POST", "/v1/identities/agent/aauth/sign-request", "wrong", signReq); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/aauth/sign-request", "admin-secret", signReq); code != 401 {
		t.Fatalf("the admin token signed: %d", code)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/aauth/sign-request", libTok, signReq); code != 403 {
		t.Fatalf("a keys-only client used the AAuth module: %d", code)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/aauth/sign-request", agentTok,
		map[string]any{"method": "GET", "url": "https://evil.example/mcp"}); code != 403 {
		t.Fatalf("foreign server: %d", code)
	}
	code, signed := w.call("POST", "/v1/identities/agent/aauth/sign-request", agentTok, signReq)
	if code != 200 {
		t.Fatalf("sign-request: %d %v", code, signed)
	}
	if res := send(t, w.resource.Client(), "POST", mcp, payload, jsonCT, signed["headers"].(map[string]any)); res.StatusCode != 200 {
		t.Fatalf("resource refused the module's request: %d %s", res.StatusCode, res.Header.Get("Signature-Error"))
	}
	res, _ := w.resource.Client().Post(mcp, "application/json", bytes.NewReader(payload))
	hdrs := map[string]string{}
	for k := range res.Header {
		hdrs[k] = res.Header.Get(k)
	}
	if _, ch := w.call("POST", "/v1/identities/agent/aauth/challenge", agentTok,
		map[string]any{"method": "POST", "url": mcp, "status": res.StatusCode, "headers": hdrs}); ch["action"] != "retry" {
		t.Fatalf("challenge for an unsigned request: %v", ch)
	}
	if code, info := w.call("GET", "/v1/identities/agent", "admin-secret", nil); code != 200 || info["aauth"].(map[string]any)["token_expires_at"] == nil {
		t.Fatalf("identity info: %d %v", code, info)
	}
	if code, _ := w.call("GET", "/v1/identities/agent/keys", agentTok, nil); code != 403 {
		t.Fatalf("an aauth-only client listed keys: %d", code)
	}

	// --- AAuth from a client library, through the core alone ----------------------------------------
	_, keys := w.call("GET", "/v1/identities/agent/keys", libTok, nil)
	var durable jose.JWK
	for _, k := range keys["keys"].([]any) {
		km := k.(map[string]any)
		if km["purpose"] == "aauth-durable" {
			durable, _ = jose.JWKFrom(km["public_jwk"])
			if km["alg"] != alg {
				t.Fatalf("durable key alg %v, want %s", km["alg"], alg)
			}
		}
	}
	code, eph := w.call("POST", "/v1/identities/agent/keys", libTok, map[string]any{"purpose": "aauth-ephemeral"})
	if code != 200 {
		t.Fatalf("create memory key: %d %v", code, eph)
	}
	ephJWK, _ := jose.JWKFrom(eph["public_jwk"])
	now := time.Now().Unix()
	namingClaims := func(j jose.JWK) map[string]any {
		return map[string]any{"iss": durable.JKTURN(), "iat": now, "exp": now + 300,
			"cnf": map[string]any{"jwk": j.AsMap()}, "jti": fmt.Sprintf("jti-%d-%s", now, j.Thumbprint()[:8])}
	}
	foreign := mustForeignJWK(t)
	if code, out := w.call("POST", "/v1/identities/agent/keys/aauth-durable/sign/jws", libTok,
		map[string]any{"header": map[string]any{"typ": "jkt-s256+jwt"}, "claims": namingClaims(foreign)}); code != 403 {
		t.Fatalf("the durable key named a foreign key: %d %v", code, out)
	}
	code, nj := w.call("POST", "/v1/identities/agent/keys/aauth-durable/sign/jws", libTok,
		map[string]any{"header": map[string]any{"typ": "jkt-s256+jwt"}, "claims": namingClaims(ephJWK)})
	if code != 200 {
		t.Fatalf("naming JWT: %d %v", code, nj)
	}
	refreshURL := w.provider.URL + "/ap/refresh"
	ephName := eph["name"].(string)
	code, rs := w.call("POST", "/v1/identities/agent/keys/"+ephName+"/sign/http-message", libTok, map[string]any{
		"method": "POST", "url": refreshURL, "headers": jsonCT, "body": []byte("{}"),
		"signature_key": map[string]any{"scheme": "jkt-jwt", "jwt": nj["jws"]}})
	if code != 200 {
		t.Fatalf("sign the refresh: %d %v", code, rs)
	}
	res = send(t, http.DefaultClient, "POST", refreshURL, []byte("{}"), jsonCT, rs["headers"].(map[string]any))
	var tr struct {
		AgentToken string `json:"agent_token"`
	}
	json.NewDecoder(res.Body).Decode(&tr)
	if res.StatusCode != 200 || tr.AgentToken == "" {
		t.Fatalf("the provider refused the library's refresh: %d", res.StatusCode)
	}
	code, rq := w.call("POST", "/v1/identities/agent/keys/"+ephName+"/sign/http-message", libTok, map[string]any{
		"method": "POST", "url": mcp, "headers": jsonCT, "body": payload,
		"signature_key": map[string]any{"scheme": "jwt", "jwt": tr.AgentToken}})
	if code != 200 {
		t.Fatalf("sign with the library's token: %d %v", code, rq)
	}
	if res := send(t, w.resource.Client(), "POST", mcp, payload, jsonCT, rq["headers"].(map[string]any)); res.StatusCode != 200 {
		t.Fatalf("resource refused the library's request: %d %s", res.StatusCode, res.Header.Get("Signature-Error"))
	}

	// --- OAuth client assertions and DPoP proofs through the core ------------------------------------
	w.cmd("key", "create", "agent", "gh", "--purpose", "oauth-client", "--client-id", "agent-1", "--issuer", "https://as.example", "--store", store)
	w.cmd("key", "create", "agent", "dp", "--purpose", "dpop", "--origin", "https://api.example", "--store", store)
	assertion := func(aud string) map[string]any {
		return map[string]any{"claims": map[string]any{"iss": "agent-1", "sub": "agent-1", "aud": aud,
			"iat": now, "exp": now + 120, "jti": fmt.Sprintf("a-%d-%s", now, aud[8:12])}}
	}
	code, as := w.call("POST", "/v1/identities/agent/keys/gh/sign/jws", libTok, assertion("https://as.example"))
	if code != 200 {
		t.Fatalf("client assertion: %d %v", code, as)
	}
	ghJWK := publicOf(t, keys, w, libTok, "gh")
	pub, _ := ghJWK.PublicKey()
	if h, c, err := jose.Verify(as["jws"].(string), pub); err != nil || c["aud"] != "https://as.example" || h["kid"] != ghJWK.Thumbprint() || h["typ"] != "client-authentication+jwt" {
		t.Fatalf("assertion does not verify: %v %v %v", h, c, err)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/keys/gh/sign/jws", libTok, assertion("https://as.example/token")); code != 403 {
		t.Fatalf("assertion for a token endpoint: %d", code)
	}
	// The OAuth module: one call, the key's own settings, scope oauth.
	oauthTok := w.grant("agent", "oauth-client", "oauth")
	if code, _ := w.call("POST", "/v1/identities/agent/oauth/client-assertion", libTok, map[string]any{"key": "gh"}); code != 403 {
		t.Fatalf("a keys-only client used the OAuth module: %d", code)
	}
	code, oa := w.call("POST", "/v1/identities/agent/oauth/client-assertion", oauthTok, map[string]any{"key": "gh"})
	if code != 200 || oa["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("module assertion: %d %v", code, oa)
	}
	if _, c, err := jose.Verify(oa["assertion"].(string), pub); err != nil || c["iss"] != "agent-1" || c["aud"] != "https://as.example" {
		t.Fatalf("module assertion does not verify: %v %v", c, err)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/oauth/client-assertion", oauthTok,
		map[string]any{"key": "gh", "issuer": "https://evil.example"}); code != 403 {
		t.Fatalf("module assertion for a foreign issuer: %d", code)
	}
	if code, out := w.call("POST", "/v1/identities/agent/oauth/client-assertion", oauthTok,
		map[string]any{"key": "gh", "audience": "https://as.example"}); code != 400 {
		t.Fatalf("the old audience field was not refused: %d %v", code, out)
	}
	if code, out := w.call("POST", "/v1/identities/agent/oauth/client-assertion", oauthTok, map[string]any{"key": "nope"}); code != 400 {
		t.Fatalf("unknown key: %d %v", code, out)
	}
	if code, jwks := w.call("GET", "/v1/identities/agent/oauth/jwks", oauthTok, nil); code != 200 ||
		jwks["keys"].([]any)[0].(map[string]any)["kid"] != ghJWK.Thumbprint() {
		t.Fatalf("JWKS: %d %v", code, jwks)
	}
	proof := func(htu string) map[string]any {
		return map[string]any{"header": map[string]any{"typ": "dpop+jwt"},
			"claims": map[string]any{"htm": "GET", "htu": htu, "iat": now, "jti": "p-" + htu[8:16] + "-0001"}}
	}
	if code, out := w.call("POST", "/v1/identities/agent/keys/dp/sign/jws", libTok, proof("https://api.example/v1/x")); code != 200 {
		t.Fatalf("DPoP proof: %d %v", code, out)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/keys/dp/sign/jws", libTok, proof("https://evil.example/v1/x")); code != 403 {
		t.Fatalf("DPoP proof for a foreign origin: %d", code)
	}
	if code, _ := w.call("POST", "/v1/identities/agent/keys/gh/sign/http-message", libTok,
		map[string]any{"method": "GET", "url": mcp, "signature_key": map[string]any{"scheme": "hwk"}}); code != 403 {
		t.Fatalf("an oauth-client key signed an HTTP message: %d", code)
	}

	// --- status, revoke, retire ----------------------------------------------------------------------
	if !strings.Contains(w.cmd("status", "agent"), "aauth:agent@") {
		t.Fatal("status does not show the agent")
	}
	w.cmd("revoke", "agent", "--client", "agent")
	if code, _ := w.call("POST", "/v1/identities/agent/aauth/sign-request", agentTok, signReq); code != 401 {
		t.Fatalf("revoked client still signs: %d", code)
	}
	w.cmd("retire", "agent", "--yes")
	if _, err := os.Stat(filepath.Join(paths.Identities(w.home), "agent")); !os.IsNotExist(err) {
		t.Fatal("retire left the identity folder")
	}
}

func publicOf(t *testing.T, _ map[string]any, w *world, token, name string) jose.JWK {
	_, keys := w.call("GET", "/v1/identities/agent/keys", token, nil)
	for _, k := range keys["keys"].([]any) {
		km := k.(map[string]any)
		if km["name"] == name {
			j, err := jose.JWKFrom(km["public_jwk"])
			if err != nil {
				t.Fatal(err)
			}
			return j
		}
	}
	t.Fatalf("no key %s", name)
	return jose.JWK{}
}

func mustForeignJWK(t *testing.T) jose.JWK {
	k, _ := aauthgo.GenerateKey(aauthgo.AlgEd25519)
	j, err := jose.PublicJWK(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// TestRekey moves an enrolled identity to a new durable key (the Secure Enclave with
// AGENTKEY_TEST_SE=1, else a file ES256 key): same agent, same clients, old key deleted.
func TestRekey(t *testing.T) {
	w := newWorld(t)
	mcp := w.resource.URL + "/mcp"
	w.cmd("aauth", "enroll", "agent", "--provider", w.provider.URL, "--code", "c0de", "--store", "file")
	w.cmd("aauth", "servers", "agent", "add", mcp)
	tok := w.grant("agent", "agent")
	signReq := map[string]any{"method": "POST", "url": mcp, "headers": jsonCT, "body": payload}
	signAndSend := func() {
		t.Helper()
		code, signed := w.call("POST", "/v1/identities/agent/aauth/sign-request", tok, signReq)
		if code != 200 {
			t.Fatalf("sign-request: %d %v", code, signed)
		}
		if res := send(t, w.resource.Client(), "POST", mcp, payload, jsonCT, signed["headers"].(map[string]any)); res.StatusCode != 200 {
			t.Fatalf("resource refused: %d %s", res.StatusCode, res.Header.Get("Signature-Error"))
		}
	}
	signAndSend()
	before := w.cmd("key", "list", "agent")
	oldURN := before[strings.Index(before, "urn:jkt:sha-256:"):]
	oldURN = strings.TrimSpace(strings.SplitN(oldURN, "\n", 2)[0])
	var tmp bytes.Buffer
	if err := run([]string{"aauth", "rekey", "agent", "--code", "wrong", "--store", "file", "--alg", "ES256"}, &tmp); err == nil {
		t.Fatal("rekey with a wrong code succeeded")
	}
	if strings.Contains(w.cmd("key", "list", "agent"), "aauth-durable-next") {
		t.Fatal("a refused rekey left its new key behind")
	}
	w.reg.mu.Lock()
	w.reg.code = "c0de-2"
	w.reg.mu.Unlock()
	store := "file"
	if os.Getenv("AGENTKEY_TEST_SE") == "1" {
		store = "secure-enclave"
	}
	out := w.cmd("aauth", "rekey", "agent", "--code", "c0de-2", "--store", store, "--alg", "ES256")
	if !strings.Contains(out, "now uses durable key") || !strings.Contains(out, "aauth:agent@") {
		t.Fatalf("rekey: %s", out)
	}
	list := w.cmd("key", "list", "agent")
	if strings.Contains(list, oldURN) || !strings.Contains(list, "ES256") || !strings.Contains(list, store) || strings.Contains(list, "-next") {
		t.Fatalf("keys after rekey: %s", list)
	}
	dir := filepath.Join(paths.Identities(w.home), "agent")
	files, _ := os.ReadDir(dir)
	keyFiles := 0
	for _, f := range files {
		if strings.HasPrefix(f.Name(), "aauth-durable") {
			keyFiles++
			if strings.Contains(f.Name(), "-next") {
				t.Fatalf("the new key kept its temporary name: %s", f.Name())
			}
		}
	}
	if keyFiles != 1 {
		t.Fatalf("%d durable key files after rekey, want 1", keyFiles)
	}
	signAndSend() // the daemon reloads the identity, refreshes with the new key, same client token
}
