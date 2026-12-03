// Package aauthop is the AAuth module: enrollment, the two-key refresh, request signing and
// challenge handling for one identity (draft-hardt-oauth-aauth-protocol-11,
// draft-hardt-aauth-bootstrap-02), on aauth-go.
//
//   - The durable key (the identity's aauth-durable key) is shown only to the agent provider: it
//     enrolls (hwk) and names each new ephemeral key in a jkt-jwt at refresh.
//   - The ephemeral key is Ed25519, in memory only, new for every Agent; it signs every request.
//   - The agent token is cached until 5 minutes before its own exp claim, compared with the wall
//     clock (a monotonic deadline is wrong after a laptop sleeps).
package aauthop

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
)

// RefreshMargin: a token with less than this left is replaced (draft -11 §7.9.1).
const RefreshMargin = 5 * time.Minute

// OwnHeaders are the headers sign-request computes; a caller's copies are ignored.
var OwnHeaders = []string{"Signature", "Signature-Input", "Signature-Key", "Content-Digest"}

// Enroll enrolls durable with provider (hwk) and returns the agent identifier it was given.
func Enroll(ctx context.Context, provider string, durable crypto.Signer, body map[string]string) (string, error) {
	res, err := (&agentprovider.Client{BaseURL: provider}).Issue(ctx, durable, body)
	if err != nil {
		return "", err
	}
	return Subject(res.AgentToken)
}

// Agent signs as one enrolled identity.
type Agent struct {
	Provider string
	Durable  crypto.Signer
	Now      func() time.Time // wall clock; tests replace it

	refresh   func(ctx context.Context) (*agentprovider.TokenResponse, error)
	ephemeral crypto.Signer

	mu      sync.Mutex
	servers []*url.URL
	token   string
	exp     time.Time
	extra   map[string][]string // origin -> components a resource asked us to cover
}

// New makes an Agent with a fresh ephemeral key.
func New(provider string, durable crypto.Signer, servers []string) (*Agent, error) {
	eph, err := aauth.GenerateKey(aauth.AlgEd25519)
	if err != nil {
		return nil, err
	}
	a := &Agent{Provider: provider, Durable: durable, Now: time.Now, ephemeral: eph, extra: map[string][]string{}}
	client := &agentprovider.Client{BaseURL: provider}
	a.refresh = func(ctx context.Context) (*agentprovider.TokenResponse, error) {
		return client.Refresh(ctx, durable, eph, nil)
	}
	return a, a.SetServers(servers)
}

// ValidateServers checks server URLs: each must be https with a host.
func ValidateServers(servers []string) error {
	_, err := parseServers(servers)
	return err
}

func parseServers(servers []string) ([]*url.URL, error) {
	var parsed []*url.URL
	for _, s := range servers {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("server %q: need an https URL", s)
		}
		parsed = append(parsed, u)
	}
	return parsed, nil
}

// SetServers replaces the MCP servers the agent may sign for (https URLs).
func (a *Agent) SetServers(servers []string) error {
	parsed, err := parseServers(servers)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.servers = parsed
	a.mu.Unlock()
	return nil
}

// Token returns the current agent token, refreshing it when it is close to expiry.
func (a *Agent) Token(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && a.Now().Add(RefreshMargin).Before(a.exp) {
		return a.token, nil
	}
	res, err := a.refresh(ctx)
	if err != nil {
		return "", fmt.Errorf("agent token refresh: %w", err)
	}
	exp, err := expiry(res.AgentToken)
	if err != nil {
		exp = a.Now().Add(time.Duration(res.ExpiresIn) * time.Second)
	}
	a.token, a.exp = res.AgentToken, exp
	return a.token, nil
}

// TokenExpiry is the cached token's exp, or zero when there is none. Never refreshes.
func (a *Agent) TokenExpiry() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == "" {
		return time.Time{}
	}
	return a.exp
}

// Servers returns the servers the agent signs for.
func (a *Agent) Servers() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.servers))
	for i, u := range a.servers {
		out[i] = u.String()
	}
	return out
}

// Invalidate forgets the token: the next signature fetches a new one.
func (a *Agent) Invalidate() {
	a.mu.Lock()
	a.token, a.exp = "", time.Time{}
	a.mu.Unlock()
}

// ErrNotAllowed means the target is not one of the agent's servers.
var ErrNotAllowed = errors.New("not one of this identity's AAuth servers")

// SignRequest returns the headers to add to a request: Signature-Key (the agent token),
// Signature-Input, Signature, and Content-Digest when there is a body.
func (a *Agent) SignRequest(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (map[string]string, error) {
	target, err := url.Parse(rawURL)
	if err != nil || !a.Allowed(target) {
		return nil, ErrNotAllowed
	}
	var r *bytes.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	var req *http.Request
	if r != nil {
		req, err = http.NewRequestWithContext(ctx, method, target.String(), r)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, target.String(), nil)
	}
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		if !slices.ContainsFunc(OwnHeaders, func(h string) bool { return strings.EqualFold(h, k) }) {
			req.Header.Set(k, v)
		}
	}
	tok, err := a.Token(ctx)
	if err != nil {
		return nil, err
	}
	aauth.AttachSignatureKey(req, tok)
	if err := aauth.SignRequestCovering(req, a.ephemeral, "", a.extraFor(target)); err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	out := map[string]string{}
	for _, h := range OwnHeaders {
		if v := req.Header.Get(h); v != "" {
			out[h] = v
		}
	}
	return out, nil
}

// Challenge reads a resource's 401 (or AAuth 202) and says whether signing again can meet it.
func (a *Agent) Challenge(rawURL string, status int, headers map[string]string) (action, reason string) {
	target, err := url.Parse(rawURL)
	if err != nil || !a.Allowed(target) {
		return "fail", ErrNotAllowed.Error()
	}
	if v := header(headers, "Signature-Error"); v != "" {
		se, err := aauth.ParseSignatureError(v)
		if err != nil {
			return "fail", "unparsable Signature-Error: " + err.Error()
		}
		switch se.Code {
		case aauth.SigErrInvalidInput:
			if len(se.RequiredInput) == 0 {
				return "fail", "invalid_input without required_input"
			}
			a.addExtra(target, se.RequiredInput)
			return "retry", "covering " + strings.Join(se.RequiredInput, " ")
		case aauth.SigErrExpiredJWT, aauth.SigErrRevokedJWT:
			a.Invalidate()
			return "retry", se.Code + " (refreshing the agent token)"
		case aauth.SigErrClockSkew:
			return "retry", se.Code
		default:
			return "fail", "signature error " + se.Code
		}
	}
	if v := header(headers, "AAuth-Requirement"); v != "" {
		req, err := aauth.ParseRequirement(v)
		if err != nil {
			return "fail", "unparsable AAuth-Requirement: " + err.Error()
		}
		if req.Requirement == aauth.RequirementAgentToken {
			return "retry", "agent-token"
		}
		return "fail", fmt.Sprintf("requirement=%s is not supported yet (agent identity only)", req.Requirement)
	}
	return "fail", fmt.Sprintf("status %d is not an AAuth challenge", status)
}

// Allowed: same scheme and host as a server, and its path or below.
func (a *Agent) Allowed(u *url.URL) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.servers {
		if u.Scheme == s.Scheme && strings.EqualFold(u.Host, s.Host) && strings.HasPrefix(u.Path, s.Path) {
			return true
		}
	}
	return false
}

func (a *Agent) extraFor(u *url.URL) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.extra[u.Scheme+"://"+u.Host])
}

func (a *Agent) addExtra(u *url.URL, components []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o := u.Scheme + "://" + u.Host
	for _, c := range components {
		if !slices.Contains(a.extra[o], c) {
			a.extra[o] = append(a.extra[o], c)
		}
	}
}

// Subject reads sub from a JWT without verifying it (our own provider just issued it to us).
func Subject(token string) (string, error) {
	var c struct {
		Sub string `json:"sub"`
	}
	if err := claims(token, &c); err != nil || c.Sub == "" {
		return "", errors.New("agent token has no sub")
	}
	return c.Sub, nil
}

func expiry(token string) (time.Time, error) {
	var c struct {
		Exp int64 `json:"exp"`
	}
	if err := claims(token, &c); err != nil || c.Exp == 0 {
		return time.Time{}, errors.New("agent token has no exp")
	}
	return time.Unix(c.Exp, 0), nil // wall time, no monotonic reading
}

func claims(token string, v any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("malformed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

func header(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}
