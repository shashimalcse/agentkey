// Package server is agentkeyd's local API: HTTP with JSON over a unix socket (0600).
//
//	GET  /v1/health                                   no auth   {version}
//	GET  /v1/identities/{id}                          client or admin token
//	POST /v1/identities/{id}/aauth/sign-request       client token   {method, url, headers, body} -> {headers}
//	POST /v1/identities/{id}/aauth/challenge          client token   {method, url, status, headers} -> {action, reason}
//
// Callers send "Authorization: AgentKey <token>". A client token is valid for one identity; the
// admin token (written by the daemon for the local CLI) only reads identity details. There is no
// endpoint that signs caller-chosen bytes or returns a private key.
//
// Identities are read from disk on first use and again whenever identity.toml or clients.json
// changes, so the CLI never needs to talk to a running daemon to change them.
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
	"sync"
	"time"

	"github.com/shashimalcse/agentkey/internal/aauthop"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/keystore"
)

// Version of the API and daemon.
const Version = "0.1.0"

const maxBody = 8 << 20

// Server serves the identities under one data dir.
type Server struct {
	Identities string // <data dir>/identities
	AdminToken string
	Logger     *log.Logger

	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	id      *identity.Identity
	clients map[string]identity.Client
	stamp   string
	agent   *aauthop.Agent
	agentOf string // durable key URI + provider the agent was built for
}

type peerKey struct{}

// Handler is the API's HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"version": Version})
	})
	mux.HandleFunc("GET /v1/identities/{id}", s.identityInfo)
	mux.HandleFunc("POST /v1/identities/{id}/aauth/sign-request", s.signRequest)
	mux.HandleFunc("POST /v1/identities/{id}/aauth/challenge", s.challenge)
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

// --- handlers ---------------------------------------------------------------------------------

func (s *Server) identityInfo(w http.ResponseWriter, r *http.Request) {
	e, client, ok := s.authorize(w, r, true)
	if !ok {
		return
	}
	keys := map[string]any{}
	for name, k := range e.id.Keys {
		keys[name] = map[string]any{"purpose": k.Purpose, "alg": k.Alg, "store": k.Store,
			"hardware": k.Hardware, "public_jwk": k.PublicJWK}
	}
	out := map[string]any{"name": e.id.Name, "keys": keys}
	if a := e.id.AAuth; a != nil {
		info := map[string]any{"provider": a.Provider, "agent": a.Agent, "durable_key": a.DurableKey,
			"servers": a.Servers, "token_expires_at": nil}
		if e.agent != nil {
			if exp := e.agent.TokenExpiry(); !exp.IsZero() {
				info["token_expires_at"] = exp.Unix()
			}
		}
		out["aauth"] = info
	}
	_ = client
	writeJSON(w, http.StatusOK, out)
}

type signRequestBody struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"` // base64 in JSON: the exact bytes the client will send
}

func (s *Server) signRequest(w http.ResponseWriter, r *http.Request) {
	e, client, ok := s.authorize(w, r, false)
	if !ok {
		return
	}
	var in signRequestBody
	if !decode(w, r, &in) {
		return
	}
	agent, err := s.agentFor(e)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	headers, err := agent.SignRequest(r.Context(), in.Method, in.URL, in.Headers, in.Body)
	switch {
	case errors.Is(err, aauthop.ErrNotAllowed):
		e.id.Audit(client, pidOf(r), "aauth.sign-request", "REFUSED "+in.Method+" "+in.URL)
		writeError(w, http.StatusForbidden, fmt.Sprintf("%s is not one of identity %s's AAuth servers", in.URL, e.id.Name))
		return
	case err != nil:
		e.id.Audit(client, pidOf(r), "aauth.sign-request", "ERROR "+in.Method+" "+in.URL+": "+err.Error())
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	e.id.Audit(client, pidOf(r), "aauth.sign-request", in.Method+" "+in.URL+" "+describeRPC(in.Body))
	s.logf("SIGN %s %s %s %s", e.id.Name, in.Method, in.URL, describeRPC(in.Body))
	writeJSON(w, http.StatusOK, map[string]any{"headers": headers})
}

type challengeBody struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	e, client, ok := s.authorize(w, r, false)
	if !ok {
		return
	}
	var in challengeBody
	if !decode(w, r, &in) {
		return
	}
	agent, err := s.agentFor(e)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	action, reason := agent.Challenge(in.URL, in.Status, in.Headers)
	e.id.Audit(client, pidOf(r), "aauth.challenge", fmt.Sprintf("%d %s -> %s (%s)", in.Status, in.URL, action, reason))
	s.logf("CHALLENGE %s %d %s -> %s (%s)", e.id.Name, in.Status, in.URL, action, reason)
	writeJSON(w, http.StatusOK, map[string]string{"action": action, "reason": reason})
}

// --- identities ---------------------------------------------------------------------------------

// authorize loads the identity and checks the caller's token: a client token for it, or (when
// admin is allowed) the admin token. It writes the error response itself.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, admin bool) (*entry, string, bool) {
	name := r.PathValue("id")
	e, err := s.entry(name)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return nil, "", false
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "AgentKey ")
	if admin && s.AdminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.AdminToken)) == 1 {
		return e, "admin", true
	}
	client := identity.ClientFor(e.clients, token)
	if client == "" {
		writeError(w, http.StatusUnauthorized, "missing or wrong client token for identity "+name)
		return nil, "", false
	}
	return e, client, true
}

// entry returns the identity, reloading it when its files changed.
func (s *Server) entry(name string) (*entry, error) {
	if err := identity.ValidateName(name); err != nil {
		return nil, fmt.Errorf("%w: %s", identity.ErrNotFound, name)
	}
	dir := identity.Path(s.Identities, name)
	stamp := stampOf(identity.ConfigFiles(dir))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = map[string]*entry{}
	}
	if e := s.entries[name]; e != nil && e.stamp == stamp {
		return e, nil
	}
	id, err := identity.Load(s.Identities, name)
	if err != nil {
		delete(s.entries, name)
		return nil, err
	}
	clients, err := id.Clients()
	if err != nil {
		return nil, err
	}
	e := &entry{id: id, clients: clients, stamp: stamp}
	if old := s.entries[name]; old != nil { // keep the ephemeral key and token across edits
		e.agent, e.agentOf = old.agent, old.agentOf
	}
	s.entries[name] = e
	return e, nil
}

// agentFor returns the identity's AAuth agent, building it when its durable key or provider
// changed, and applying the current server list.
func (s *Server) agentFor(e *entry) (*aauthop.Agent, error) {
	a := e.id.AAuth
	if a == nil || a.Agent == "" {
		return nil, fmt.Errorf("identity %s is not enrolled with an AAuth provider", e.id.Name)
	}
	k := e.id.Keys[a.DurableKey]
	if k == nil {
		return nil, fmt.Errorf("identity %s: durable key %q is missing", e.id.Name, a.DurableKey)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	of := k.URI + "|" + a.Provider
	if e.agent == nil || e.agentOf != of {
		durable, err := keystore.Open(k.URI)
		if err != nil {
			return nil, fmt.Errorf("identity %s: durable key: %w", e.id.Name, err)
		}
		agent, err := aauthop.New(a.Provider, durable, a.Servers)
		if err != nil {
			return nil, err
		}
		e.agent, e.agentOf = agent, of
		s.logf("identity %s: %s via %s", e.id.Name, a.Agent, a.Provider)
		return agent, nil
	}
	if err := e.agent.SetServers(a.Servers); err != nil {
		return nil, err
	}
	return e.agent, nil
}

func stampOf(files []string) string {
	var b strings.Builder
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%d.%d;", st.ModTime().UnixNano(), st.Size())
		} else {
			b.WriteString("-;")
		}
	}
	return b.String()
}

// --- listening ---------------------------------------------------------------------------------

// Listen binds the socket (0600). It refuses when a daemon already answers there and removes a
// stale socket left by one that died.
func Listen(path string) (net.Listener, error) {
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

// --- helpers -------------------------------------------------------------------------------------

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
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
