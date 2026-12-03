package main

// End to end, in-process: aauth-go's own agent provider and resource guard, the agentkey CLI
// (enroll, servers, grant, status, retire) and the daemon's API over a real unix socket.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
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

func TestEndToEnd(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "ak") // short: unix socket paths are limited to 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("AGENTKEY_HOME", home)

	// The agent provider.
	pmux := http.NewServeMux()
	ps := httptest.NewServer(pmux)
	defer ps.Close()
	apKey, _ := aauth.GenerateKey(aauth.AlgEd25519)
	ap, err := agentprovider.New(agentprovider.Config{Issuer: ps.URL, Key: apKey,
		Registrar: &testRegistrar{code: "c0de", enrolled: map[string]string{}}})
	if err != nil {
		t.Fatal(err)
	}
	ap.Register(pmux)

	// A resource that requires an agent identity.
	rmux := http.NewServeMux()
	rs := httptest.NewTLSServer(rmux)
	defer rs.Close()
	guard, err := aauth.NewResourceGuard(aauth.ResourceGuardConfig{Resource: rs.URL, Verify: aauth.TokenVerifyOptions{
		Resolver: aauth.NewJWKSResolver(http.DefaultClient), InsecureSkipIdentifierCheck: true}})
	if err != nil {
		t.Fatal(err)
	}
	rmux.Handle("/mcp", guard.Require(aauth.Access{Level: aauth.AccessAgent}, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("verified")) })))

	cmd := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, &out); err != nil {
			t.Fatalf("agentkey %s: %v\n%s", strings.Join(args, " "), err, out.String())
		}
		return out.String()
	}
	out := cmd("aauth", "enroll", "hermes", "--provider", ps.URL, "--code", "c0de")
	if !strings.Contains(out, "aauth:hermes@") {
		t.Fatalf("enroll: %s", out)
	}
	var tmp bytes.Buffer
	if err := run([]string{"aauth", "enroll", "hermes", "--provider", ps.URL, "--code", "x"}, &tmp); err == nil {
		t.Fatal("a second enrollment of the same identity was allowed")
	}
	cmd("aauth", "servers", "hermes", "add", rs.URL+"/mcp")
	tokFile := filepath.Join(home, "client.token")
	cmd("grant", "hermes", "--client", "test", "--out", tokFile)
	tok, _ := os.ReadFile(tokFile)

	// The daemon, on a real socket.
	l, err := server.Listen(paths.Socket(home))
	if err != nil {
		t.Fatal(err)
	}
	srv := &server.Server{Identities: paths.Identities(home), AdminToken: "admin-secret"}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: server.ConnContext}
	go hs.Serve(l)
	defer hs.Close()
	api := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", paths.Socket(home))
	}}}
	call := func(method, path, token string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, "http://agentkeyd"+path, &buf)
		req.Header.Set("Authorization", "AgentKey "+token)
		res, err := api.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		json.NewDecoder(res.Body).Decode(&m)
		return res.StatusCode, m
	}

	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}`)
	signReq := map[string]any{"method": "POST", "url": rs.URL + "/mcp",
		"headers": map[string]string{"Content-Type": "application/json"}, "body": payload}
	if code, _ := call("POST", "/v1/identities/hermes/aauth/sign-request", "wrong", signReq); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := call("POST", "/v1/identities/hermes/aauth/sign-request", "admin-secret", signReq); code != 401 {
		t.Fatalf("the admin token signed: %d", code)
	}
	if code, _ := call("POST", "/v1/identities/hermes/aauth/sign-request", string(tok),
		map[string]any{"method": "GET", "url": "https://evil.example/mcp"}); code != 403 {
		t.Fatalf("foreign server: %d", code)
	}
	code, signed := call("POST", "/v1/identities/hermes/aauth/sign-request", string(tok), signReq)
	if code != 200 {
		t.Fatalf("sign-request: %d %v", code, signed)
	}

	// The resource verifies the signature, the agent token and its binding.
	req, _ := http.NewRequest("POST", rs.URL+"/mcp", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range signed["headers"].(map[string]any) {
		req.Header.Set(k, v.(string))
	}
	res, err := rs.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("resource refused the signed request: %d %s %s", res.StatusCode,
			res.Header.Get("Signature-Error"), res.Header.Get("AAuth-Requirement"))
	}
	// Unsigned: the resource challenges, and the daemon says a new signature meets it.
	res, _ = rs.Client().Post(rs.URL+"/mcp", "application/json", bytes.NewReader(payload))
	hdrs := map[string]string{}
	for k := range res.Header {
		hdrs[k] = res.Header.Get(k)
	}
	if _, ch := call("POST", "/v1/identities/hermes/aauth/challenge", string(tok),
		map[string]any{"method": "POST", "url": rs.URL + "/mcp", "status": res.StatusCode, "headers": hdrs}); ch["action"] != "retry" {
		t.Fatalf("challenge for an unsigned request: %v", ch)
	}

	// The admin token reads identity details, with the token's expiry.
	code, info := call("GET", "/v1/identities/hermes", "admin-secret", nil)
	if code != 200 || info["aauth"].(map[string]any)["token_expires_at"] == nil {
		t.Fatalf("identity info: %d %v", code, info)
	}
	if !strings.Contains(cmd("status", "hermes"), "aauth:hermes@") {
		t.Fatal("status does not show the agent")
	}

	// Revoking the client ends its access at once (the daemon reloads clients.json).
	cmd("revoke", "hermes", "--client", "test")
	if code, _ := call("POST", "/v1/identities/hermes/aauth/sign-request", string(tok), signReq); code != 401 {
		t.Fatalf("revoked client still signs: %d", code)
	}
	cmd("retire", "hermes", "--yes")
	if _, err := os.Stat(filepath.Join(paths.Identities(home), "hermes")); !os.IsNotExist(err) {
		t.Fatal("retire left the identity folder")
	}
}

func (r *testRegistrar) AuthorizeSubagent(context.Context, *agentprovider.SubagentRequest) (*agentprovider.SubagentGrant, error) {
	return nil, errors.New("no sub-agents")
}
