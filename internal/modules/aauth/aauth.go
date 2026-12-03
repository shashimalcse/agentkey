// Package aauth is the AAuth module (draft-hardt-oauth-aauth-protocol-11,
// draft-hardt-aauth-bootstrap-02): enrollment, the two-key refresh, an agent-token cache, request
// signing and challenge handling, built only from core calls. The core's policies decide what its
// keys may sign; this module decides what to ask for, and talks to the agent provider.
//
//   - Enrollment: the durable key signs POST <provider>/ap/token with hwk.
//   - Refresh: a new aauth-ephemeral key in the memory store; the durable key signs a naming JWT
//     for it; the ephemeral key signs POST <provider>/ap/refresh with jkt-jwt.
//   - Requests: the ephemeral key signs with jwt, presenting the agent token.
//   - The token is cached until 5 minutes before its exp claim, on the wall clock.
package aauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shashimalcse/agentkey/internal/core"
	"github.com/shashimalcse/agentkey/internal/httpsig"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/policy"
	"github.com/shashimalcse/agentkey/internal/sfv"
)

// RefreshMargin: a token with less than this left is replaced (draft -11 §7.9.1).
const RefreshMargin = 5 * time.Minute

// NamingLifetime of the naming JWTs this module asks the durable key to sign.
const NamingLifetime = 5 * time.Minute

// Module runs AAuth for every identity of a Core.
type Module struct {
	Core *core.Core
	HTTP *http.Client
	Now  func() time.Time

	mu     sync.Mutex
	agents map[string]*agent
}

// New returns a module on c.
func New(c *core.Core) *Module {
	return &Module{Core: c, HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
}

type agent struct {
	mu    sync.Mutex
	of    string // durable key URI | provider: a change means a new agent
	eph   string // the memory key's name
	ephJ  jose.JWK
	token string
	exp   time.Time
	extra map[string][]string // origin -> components a resource asked us to cover
}

// Enroll enrolls the identity's durable key with its provider and returns the agent identifier.
// The identity must already name its provider and durable key.
func (m *Module) Enroll(ctx context.Context, name string, body map[string]string) (string, error) {
	id, _, err := m.Core.Identity(name)
	if err != nil {
		return "", err
	}
	if id.AAuth == nil || id.AAuth.DurableKey == "" {
		return "", fmt.Errorf("identity %s has no durable key", name)
	}
	return m.EnrollKey(ctx, name, id.AAuth.DurableKey, body)
}

// EnrollKey enrolls one of the identity's aauth-durable keys (for example a new key during a
// rekey) and returns the agent identifier the provider gave it.
func (m *Module) EnrollKey(ctx context.Context, name, key string, body map[string]string) (string, error) {
	id, _, err := m.Core.Identity(name)
	if err != nil {
		return "", err
	}
	if id.AAuth == nil || id.AAuth.Provider == "" {
		return "", fmt.Errorf("identity %s has no AAuth provider", name)
	}
	data, _ := json.Marshal(body)
	res, err := m.post(ctx, name, key, id.AAuth.TokenURL(), data, httpsig.SchemeHWK, "")
	if err != nil {
		return "", err
	}
	return subject(res.AgentToken)
}

// SignRequest returns the headers that sign a request as the identity's agent.
func (m *Module) SignRequest(ctx context.Context, name, method, rawURL string, headers map[string]string, body []byte) (map[string]string, error) {
	id, _, err := m.Core.Identity(name)
	if err != nil {
		return nil, err
	}
	if !policy.ServerAllowed(id, rawURL) {
		return nil, &policy.RefusedError{Reason: fmt.Sprintf("%s is not one of identity %s's AAuth servers", rawURL, name)}
	}
	a, err := m.agentFor(id)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := m.ensureToken(ctx, id, a); err != nil {
		return nil, err
	}
	return m.Core.SignHTTP(name, a.eph, core.HTTPRequest{
		Message: httpsig.Message{Method: method, URL: rawURL, Headers: headers, Body: body},
		Scheme:  httpsig.SchemeJWT, JWT: a.token, Components: a.extra[origin(rawURL)],
	})
}

// Challenge reads a resource's 401 (or AAuth 202) and says whether signing again can meet it.
func (m *Module) Challenge(name, rawURL string, status int, headers map[string]string) (action, reason string, err error) {
	id, _, err := m.Core.Identity(name)
	if err != nil {
		return "", "", err
	}
	if !policy.ServerAllowed(id, rawURL) {
		return "fail", "not one of this identity's AAuth servers", nil
	}
	a, err := m.agentFor(id)
	if err != nil {
		return "", "", err
	}
	if v := header(headers, "Signature-Error"); v != "" {
		d, err := sfv.ParseDictionary(v)
		if err != nil {
			return "fail", "unparsable Signature-Error: " + err.Error(), nil
		}
		code := ""
		if e, ok := d.Get("error"); ok {
			if it, ok := e.(sfv.Item); ok {
				code = fmt.Sprint(it.Value)
			}
		}
		switch code {
		case "invalid_input":
			v, _ := d.Get("required_input")
			req := sfv.Strings(v)
			if len(req) == 0 {
				return "fail", "invalid_input without required_input", nil
			}
			a.mu.Lock()
			o := origin(rawURL)
			for _, c := range req {
				if !slices.Contains(a.extra[o], c) {
					a.extra[o] = append(a.extra[o], c)
				}
			}
			a.mu.Unlock()
			return "retry", "covering " + strings.Join(req, " "), nil
		case "expired_jwt", "revoked_jwt":
			a.mu.Lock()
			a.token, a.exp = "", time.Time{}
			a.mu.Unlock()
			return "retry", code + " (refreshing the agent token)", nil
		case "clock_skew":
			return "retry", code, nil
		}
		return "fail", "signature error " + code, nil
	}
	if v := header(headers, "AAuth-Requirement"); v != "" {
		d, err := sfv.ParseDictionary(v)
		r, ok := d.Get("requirement")
		it, isItem := r.(sfv.Item)
		if err != nil || !ok || !isItem {
			return "fail", "unparsable AAuth-Requirement", nil
		}
		if fmt.Sprint(it.Value) == "agent-token" {
			return "retry", "agent-token", nil
		}
		return "fail", fmt.Sprintf("requirement=%v is not supported yet (agent identity only)", it.Value), nil
	}
	return "fail", fmt.Sprintf("status %d is not an AAuth challenge", status), nil
}

// TokenExpiry is the identity's cached agent token's exp, or zero. Never refreshes.
func (m *Module) TokenExpiry(name string) time.Time {
	m.mu.Lock()
	a := m.agents[name]
	m.mu.Unlock()
	if a == nil {
		return time.Time{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == "" {
		return time.Time{}
	}
	return a.exp
}

// --- internals -----------------------------------------------------------------------------------

func (m *Module) agentFor(id *identity.Identity) (*agent, error) {
	if id.AAuth == nil || id.AAuth.Agent == "" {
		return nil, fmt.Errorf("identity %s is not enrolled with an AAuth provider", id.Name)
	}
	k := id.Keys[id.AAuth.DurableKey]
	if k == nil {
		return nil, fmt.Errorf("identity %s: durable key %q is missing", id.Name, id.AAuth.DurableKey)
	}
	of := k.URI + "|" + id.AAuth.Provider
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.agents == nil {
		m.agents = map[string]*agent{}
	}
	if a := m.agents[id.Name]; a != nil && a.of == of {
		return a, nil
	}
	a := &agent{of: of, extra: map[string][]string{}}
	m.agents[id.Name] = a
	return a, nil
}

// ensureToken refreshes the agent token when it is missing or close to expiry. a.mu is held.
func (m *Module) ensureToken(ctx context.Context, id *identity.Identity, a *agent) error {
	if a.token != "" && m.Now().Add(RefreshMargin).Before(a.exp) {
		return nil
	}
	if a.eph != "" { // a new ephemeral key per refresh: the old one signs nothing more
		m.Core.DeleteMemoryKey(id.Name, a.eph)
	}
	eph, err := m.Core.CreateMemoryKey(id.Name, identity.PurposeAAuthEphemeral)
	if err != nil {
		return err
	}
	a.eph, a.ephJ = eph.Name, eph.PublicJWK
	durable := id.Keys[id.AAuth.DurableKey]
	dj, err := jose.JWKFrom(durable.PublicJWK)
	if err != nil {
		return err
	}
	now := m.Now()
	jti := make([]byte, 16)
	rand.Read(jti)
	naming, err := m.Core.SignJWS(id.Name, id.AAuth.DurableKey, map[string]any{"typ": policy.TypNaming}, map[string]any{
		"iss": dj.JKTURN(), "iat": now.Unix(), "exp": now.Add(NamingLifetime).Unix(),
		"cnf": map[string]any{"jwk": eph.PublicJWK.AsMap()}, "jti": jose.B64.EncodeToString(jti),
	})
	if err != nil {
		return fmt.Errorf("naming JWT: %w", err)
	}
	res, err := m.post(ctx, id.Name, eph.Name, id.AAuth.RefreshURL(), []byte("{}"), httpsig.SchemeJKTJWT, naming)
	if err != nil {
		return fmt.Errorf("agent token refresh: %w", err)
	}
	_, claims, _, _, err := jose.Parse(res.AgentToken)
	if err != nil {
		return fmt.Errorf("agent token: %w", err)
	}
	cnf, _ := claims["cnf"].(map[string]any)
	if bound, err := jose.JWKFrom(cnf["jwk"]); err != nil || !bound.Same(eph.PublicJWK) {
		return errors.New("the provider's agent token is not bound to our ephemeral key")
	}
	exp, ok := jose.NumericDate(claims, "exp")
	if !ok {
		exp = now.Unix() + res.ExpiresIn
	}
	a.token, a.exp = res.AgentToken, time.Unix(exp, 0) // wall time, no monotonic reading
	return nil
}

type tokenResponse struct {
	AgentToken string `json:"agent_token"`
	ExpiresIn  int64  `json:"expires_in"`
}

// post sends a signed JSON POST to the provider and reads a token response.
func (m *Module) post(ctx context.Context, name, key, rawURL string, body []byte, scheme, jwt string) (*tokenResponse, error) {
	headers := map[string]string{"Content-Type": "application/json"}
	signed, err := m.Core.SignHTTP(name, key, core.HTTPRequest{
		Message: httpsig.Message{Method: "POST", URL: rawURL, Headers: headers, Body: body}, Scheme: scheme, JWT: jwt,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for k, v := range signed {
		req.Header.Set(k, v)
	}
	res, err := m.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("provider: status %d: %s", res.StatusCode, strings.TrimSpace(string(b)))
	}
	var tr tokenResponse
	if err := json.Unmarshal(b, &tr); err != nil || tr.AgentToken == "" {
		return nil, fmt.Errorf("provider: malformed token response: %s", b)
	}
	return &tr, nil
}

func subject(token string) (string, error) {
	_, claims, _, _, err := jose.Parse(token)
	sub, _ := claims["sub"].(string)
	if err != nil || sub == "" {
		return "", errors.New("agent token has no sub")
	}
	return sub, nil
}

func origin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

func header(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}
