// Package server is agentkeyd's local API: HTTP with JSON over a unix socket (0600).
//
// Every call sends "Authorization: AgentKey <token>". A client token is valid for one identity
// and carries scopes; the admin token (written by the daemon for the local CLI) only reads
// identity details.
//
//	GET  /v1/health                                          no token   {version}
//	GET  /v1/identities/{id}                                 any scope, or admin
//
//	core (scope "keys")
//	GET  /v1/identities/{id}/keys
//	POST /v1/identities/{id}/keys                            {purpose: "aauth-ephemeral"} -> a memory key
//	POST /v1/identities/{id}/keys/{key}/sign/jws             {header, claims} -> {jws}
//	POST /v1/identities/{id}/keys/{key}/sign/http-message    {method, url, headers, body, signature_key, components} -> {headers}
//
//	OAuth module (scope "oauth")
//	POST /v1/identities/{id}/oauth/client-assertion          {key?, issuer?} -> {assertion, expires_at, ...}
//	GET  /v1/identities/{id}/oauth/jwks                      any scope   the oauth-client keys' public JWK Set
//
//	AAuth module (scope "aauth")
//	POST /v1/identities/{id}/aauth/sign-request              {method, url, headers, body} -> {headers}
//	POST /v1/identities/{id}/aauth/challenge                 {method, url, status, headers} -> {action, reason}
//
// Every signature passes the key's policy in the core; refusals are 403. There is no endpoint
// that returns a private key.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/shashimalcse/agentkey/internal/core"
	"github.com/shashimalcse/agentkey/internal/httpsig"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/modules/aauth"
	"github.com/shashimalcse/agentkey/internal/modules/oauth"
	"github.com/shashimalcse/agentkey/internal/policy"
)

// Version of the API and daemon.
const Version = "0.7.0"

const maxBody = 8 << 20

// Server serves the API for a Core and its modules.
type Server struct {
	Core       *core.Core
	AAuth      *aauth.Module
	OAuth      *oauth.Module
	AdminToken string
	Logger     *log.Logger
}

type peerKey struct{}

// Handler is the API's HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"version": Version})
	})
	mux.HandleFunc("GET /v1/identities/{id}", s.identityInfo)
	mux.HandleFunc("GET /v1/identities/{id}/keys", s.listKeys)
	mux.HandleFunc("POST /v1/identities/{id}/keys", s.createKey)
	mux.HandleFunc("POST /v1/identities/{id}/keys/{key}/sign/jws", s.signJWS)
	mux.HandleFunc("POST /v1/identities/{id}/keys/{key}/sign/http-message", s.signHTTP)
	mux.HandleFunc("POST /v1/identities/{id}/oauth/client-assertion", s.oauthAssertion)
	mux.HandleFunc("GET /v1/identities/{id}/oauth/jwks", s.oauthJWKS)
	mux.HandleFunc("POST /v1/identities/{id}/aauth/sign-request", s.aauthSign)
	mux.HandleFunc("POST /v1/identities/{id}/aauth/challenge", s.aauthChallenge)
	return mux
}

// ConnContext records the caller's pid for the audit log (http.Server.ConnContext).
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, peerKey{}, peerPID(c))
}

func pidOf(r *http.Request) int {
	pid, _ := r.Context().Value(peerKey{}).(int)
	return pid
}

// caller is an authorized request.
type caller struct {
	id     *identity.Identity
	client string
	pid    int
}

func (c caller) audit(op, detail string) { c.id.Audit(c.client, c.pid, op, detail) }

// --- handlers ----------------------------------------------------------------------------------

func (s *Server) identityInfo(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, "", true)
	if !ok {
		return
	}
	keys, err := s.Core.Keys(c.id.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"name": c.id.Name, "keys": keys}
	if a := c.id.AAuth; a != nil {
		info := map[string]any{"provider": a.Provider, "agent": a.Agent, "durable_key": a.DurableKey,
			"servers": a.Servers, "token_expires_at": nil}
		if exp := s.AAuth.TokenExpiry(c.id.Name); !exp.IsZero() {
			info["token_expires_at"] = exp.Unix()
		}
		out["aauth"] = info
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeKeys, false)
	if !ok {
		return
	}
	keys, err := s.Core.Keys(c.id.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeKeys, false)
	if !ok {
		return
	}
	var in struct {
		Purpose string `json:"purpose"`
	}
	if !decode(w, r, &in) {
		return
	}
	k, err := s.Core.CreateMemoryKey(c.id.Name, in.Purpose)
	if s.fail(w, err) {
		return
	}
	c.audit("keys.create", k.Name+" "+k.Purpose+" memory")
	writeJSON(w, http.StatusOK, k)
}

func (s *Server) signJWS(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeKeys, false)
	if !ok {
		return
	}
	var in struct {
		Header map[string]any `json:"header"`
		Claims map[string]any `json:"claims"`
	}
	if !decodeNumbers(w, r, &in) {
		return
	}
	key := r.PathValue("key")
	jws, err := s.Core.SignJWS(c.id.Name, key, in.Header, in.Claims)
	if err != nil {
		c.audit("sign.jws", "REFUSED key="+key+": "+err.Error())
	}
	if s.fail(w, err) {
		return
	}
	c.audit("sign.jws", fmt.Sprintf("key=%s typ=%v", key, in.Header["typ"]))
	writeJSON(w, http.StatusOK, map[string]string{"jws": jws})
}

type httpMessageBody struct {
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers"`
	Body         []byte            `json:"body"` // base64: the exact bytes the client will send
	SignatureKey struct {
		Scheme string `json:"scheme"`
		JWT    string `json:"jwt"`
	} `json:"signature_key"`
	Components []string `json:"components"`
}

func (s *Server) signHTTP(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeKeys, false)
	if !ok {
		return
	}
	var in httpMessageBody
	if !decode(w, r, &in) {
		return
	}
	key := r.PathValue("key")
	headers, err := s.Core.SignHTTP(c.id.Name, key, core.HTTPRequest{
		Message: httpsig.Message{Method: in.Method, URL: in.URL, Headers: in.Headers, Body: in.Body},
		Scheme:  in.SignatureKey.Scheme, JWT: in.SignatureKey.JWT, Components: in.Components,
	})
	detail := fmt.Sprintf("key=%s %s %s %s", key, in.SignatureKey.Scheme, in.Method, in.URL)
	if err != nil {
		c.audit("sign.http-message", "REFUSED "+detail+": "+err.Error())
	}
	if s.fail(w, err) {
		return
	}
	c.audit("sign.http-message", detail)
	writeJSON(w, http.StatusOK, map[string]any{"headers": headers})
}

func (s *Server) oauthAssertion(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeOAuth, false)
	if !ok {
		return
	}
	var in struct {
		Key    string `json:"key"`
		Issuer string `json:"issuer"`
		Old    string `json:"audience"` // before 0.5.0; refused so it isn't silently ignored
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Old != "" {
		writeError(w, http.StatusBadRequest, `"audience" is gone: send "issuer", the authorization server's issuer identifier (RFC 10070)`)
		return
	}
	a, err := s.OAuth.ClientAssertion(c.id.Name, in.Key, in.Issuer)
	if err != nil {
		c.audit("oauth.client-assertion", fmt.Sprintf("REFUSED key=%s aud=%s: %v", in.Key, in.Issuer, err))
	}
	if s.fail(w, err) {
		return
	}
	c.audit("oauth.client-assertion", fmt.Sprintf("key=%s client_id=%s aud=%s", a.Key, a.ClientID, a.Issuer))
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) oauthJWKS(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, "", true)
	if !ok {
		return
	}
	jwks, err := s.OAuth.JWKS(c.id.Name, r.URL.Query().Get("key"))
	if s.fail(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, jwks)
}

func (s *Server) aauthSign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeAAuth, false)
	if !ok {
		return
	}
	var in httpMessageBody
	if !decode(w, r, &in) {
		return
	}
	headers, err := s.AAuth.SignRequest(r.Context(), c.id.Name, in.Method, in.URL, in.Headers, in.Body)
	if err != nil {
		c.audit("aauth.sign-request", "REFUSED "+in.Method+" "+in.URL+": "+err.Error())
	}
	if s.fail(w, err) {
		return
	}
	c.audit("aauth.sign-request", in.Method+" "+in.URL+" "+describeRPC(in.Body))
	s.logf("SIGN %s %s %s %s", c.id.Name, in.Method, in.URL, describeRPC(in.Body))
	writeJSON(w, http.StatusOK, map[string]any{"headers": headers})
}

func (s *Server) aauthChallenge(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorize(w, r, identity.ScopeAAuth, false)
	if !ok {
		return
	}
	var in struct {
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
	}
	if !decode(w, r, &in) {
		return
	}
	action, reason, err := s.AAuth.Challenge(c.id.Name, in.URL, in.Status, in.Headers)
	if s.fail(w, err) {
		return
	}
	c.audit("aauth.challenge", fmt.Sprintf("%d %s -> %s (%s)", in.Status, in.URL, action, reason))
	s.logf("CHALLENGE %s %d %s -> %s (%s)", c.id.Name, in.Status, in.URL, action, reason)
	writeJSON(w, http.StatusOK, map[string]string{"action": action, "reason": reason})
}

// --- auth ----------------------------------------------------------------------------------------

// authorize loads the identity and checks the token: a client token with scope (any scope when
// scope is ""), or the admin token when admin is allowed. It writes the error itself.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, scope string, admin bool) (caller, bool) {
	name := r.PathValue("id")
	id, clients, err := s.Core.Identity(name)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return caller{}, false
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "AgentKey ")
	if admin && s.AdminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.AdminToken)) == 1 {
		return caller{id: id, client: "admin", pid: pidOf(r)}, true
	}
	client := identity.ClientFor(clients, token)
	if client == "" {
		writeError(w, http.StatusUnauthorized, "missing or wrong client token for identity "+name)
		return caller{}, false
	}
	if scope != "" && !clients[client].Has(scope) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("client %s lacks scope %q on identity %s", client, scope, name))
		return caller{}, false
	}
	return caller{id: id, client: client, pid: pidOf(r)}, true
}

// fail writes the error response for err (nil: nothing written, false returned).
func (s *Server) fail(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case policy.IsRefused(err):
		writeError(w, http.StatusForbidden, err.Error())
	case isInput(err):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, core.ErrNoKey), errors.Is(err, identity.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusServiceUnavailable, err.Error())
	}
	return true
}

func isInput(err error) bool {
	var e *oauth.InputError
	return errors.As(err, &e)
}

// --- listening -------------------------------------------------------------------------------------

// maxSocketPath is the longest unix socket path every supported system takes (sun_path is 104
// bytes on macOS, 108 on Linux, with a terminating NUL).
const maxSocketPath = 103

// Listen binds the socket (0600). It refuses when a daemon already answers there and removes a
// stale socket left by one that died.
func Listen(path string) (net.Listener, error) {
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("socket path %s is %d bytes, longer than unix sockets allow (%d): use a shorter AGENTKEY_HOME", path, len(path), maxSocketPath)
	}
	if _, err := os.Stat(path); err == nil {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("another agentkeyd is listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// --- helpers ---------------------------------------------------------------------------------------

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad request: "+err.Error())
		return false
	}
	return true
}

// decodeNumbers keeps JSON numbers exact (claims like iat and exp).
func decodeNumbers(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad request: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// describeRPC names a JSON-RPC body for the log: "tools/call add_note".
func describeRPC(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var m struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &m) != nil || m.Method == "" {
		return "(non-JSON-RPC body)"
	}
	return strings.TrimSpace(m.Method + " " + m.Params.Name)
}
