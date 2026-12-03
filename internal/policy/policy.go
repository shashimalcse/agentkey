// Package policy decides whether a key may make a signature. Each key has one purpose, and each
// purpose is a checker here; its parameters come from the identity's config. The core calls
// these before every signature, for in-daemon modules and clients alike.
//
//	aauth-durable    jws: naming JWTs for an aauth-ephemeral key this identity holds, ≤ 10 min
//	                 http-message: hwk enrollment to the identity's provider token endpoint
//	aauth-ephemeral  http-message: requests to the identity's servers with the identity's own agent
//	                 token (iss = its provider, sub = its agent) bound to this key (jwt), or the
//	                 provider refresh with a naming JWT for this key (jkt-jwt)
//	oauth-client     jws: client assertions with the configured client_id, an allowed aud, a
//	                 short exp and a jti
//	dpop             jws: dpop+jwt proofs with this key's jwk and an allowed htu origin
//	raw              anything
package policy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/shashimalcse/agentkey/internal/httpsig"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
)

// Limits.
const (
	ClockSkew          = 60 * time.Second
	MaxNamingLifetime  = 10 * time.Minute // bootstrap -02
	DefaultOAuthMaxTTL = 5 * time.Minute
	TypNaming          = "jkt-s256+jwt"
	TypDPoP            = "dpop+jwt"
	TypClientAuth      = "client-authentication+jwt" // RFC 10070
)

// RefusedError is a signature the key's policy does not allow.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "refused by policy: " + e.Reason }

func refuse(format string, a ...any) error { return &RefusedError{Reason: fmt.Sprintf(format, a...)} }

// IsRefused reports whether err is a policy refusal.
func IsRefused(err error) bool {
	var r *RefusedError
	return errors.As(err, &r)
}

// Signing is the context of one signature.
type Signing struct {
	Identity *identity.Identity
	KeyName  string
	Purpose  string
	JWK      jose.JWK // the signing key's public key
	// Held returns the public keys the identity holds with a purpose (persistent and memory).
	Held func(purpose string) []jose.JWK
	Now  time.Time
}

// JWS checks a JWS request and returns the header to sign with (the core adds alg).
func JWS(s Signing, header, claims map[string]any) (map[string]any, error) {
	switch s.Purpose {
	case identity.PurposeAAuthDurable:
		return namingJWT(s, header, claims)
	case identity.PurposeOAuthClient:
		return clientAssertion(s, header, claims)
	case identity.PurposeDPoP:
		return dpopProof(s, header, claims)
	case identity.PurposeRaw:
		return header, nil
	}
	return nil, refuse("a %s key does not sign JWS", s.Purpose)
}

// HTTP is a request to sign: the message, the Signature-Key scheme, and its JWT for jwt and
// jkt-jwt.
type HTTP struct {
	Message httpsig.Message
	Scheme  string
	JWT     string
}

// HTTPMessage checks an HTTP message signature request.
func HTTPMessage(s Signing, h HTTP) error {
	switch s.Purpose {
	case identity.PurposeAAuthDurable:
		a := s.Identity.AAuth
		if a == nil || a.Provider == "" {
			return refuse("identity %s has no AAuth provider", s.Identity.Name)
		}
		if h.Scheme != httpsig.SchemeHWK {
			return refuse("a durable key signs requests only with hwk (enrollment)")
		}
		if !strings.EqualFold(h.Message.Method, "POST") || !sameURL(h.Message.URL, a.TokenURL()) {
			return refuse("a durable key signs only POST %s", a.TokenURL())
		}
		return nil
	case identity.PurposeAAuthEphemeral:
		return ephemeralRequest(s, h)
	case identity.PurposeRaw:
		return nil
	}
	return refuse("a %s key does not sign HTTP messages", s.Purpose)
}

// ServerAllowed reports whether rawURL is under one of the identity's AAuth servers (same
// scheme and host, the server's path or below).
func ServerAllowed(id *identity.Identity, rawURL string) bool {
	if id.AAuth == nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, s := range id.AAuth.Servers {
		srv, err := url.Parse(s)
		if err == nil && u.Scheme == srv.Scheme && strings.EqualFold(u.Host, srv.Host) && strings.HasPrefix(u.Path, srv.Path) {
			return true
		}
	}
	return false
}

// --- aauth ---------------------------------------------------------------------------------------

func namingJWT(s Signing, header, claims map[string]any) (map[string]any, error) {
	if header["typ"] != TypNaming {
		return nil, refuse("a durable key signs only naming JWTs (typ %s)", TypNaming)
	}
	if err := ownJWK(s, header); err != nil {
		return nil, err
	}
	if err := onlyClaims(claims, "iss", "iat", "exp", "cnf", "jti"); err != nil {
		return nil, err
	}
	if claims["iss"] != s.JWK.JKTURN() {
		return nil, refuse("iss must be this key's %s", s.JWK.JKTURN())
	}
	iat, exp, err := window(s.Now, claims)
	if err != nil {
		return nil, err
	}
	if exp.Sub(iat) > MaxNamingLifetime || !exp.After(iat) {
		return nil, refuse("a naming JWT lives at most %s", MaxNamingLifetime)
	}
	if err := jti(claims); err != nil {
		return nil, err
	}
	cnf, _ := claims["cnf"].(map[string]any)
	named, err := jose.JWKFrom(cnf["jwk"])
	if err != nil {
		return nil, refuse("cnf.jwk is not a public key")
	}
	if !holds(s, identity.PurposeAAuthEphemeral, named) {
		return nil, refuse("cnf.jwk must be an aauth-ephemeral key that identity %s holds in agentkey", s.Identity.Name)
	}
	return map[string]any{"typ": TypNaming, "jwk": s.JWK.AsMap()}, nil
}

func ephemeralRequest(s Signing, h HTTP) error {
	a := s.Identity.AAuth
	if a == nil || a.Provider == "" {
		return refuse("identity %s is not enrolled with an AAuth provider", s.Identity.Name)
	}
	switch h.Scheme {
	case httpsig.SchemeJWT:
		if !ServerAllowed(s.Identity, h.Message.URL) {
			return refuse("%s is not one of identity %s's AAuth servers", h.Message.URL, s.Identity.Name)
		}
		return agentToken(s, h.JWT)
	case httpsig.SchemeJKTJWT:
		if !strings.EqualFold(h.Message.Method, "POST") || !sameURL(h.Message.URL, a.RefreshURL()) {
			return refuse("jkt-jwt requests go only to POST %s", a.RefreshURL())
		}
		_, claims, _, _, err := jose.Parse(h.JWT)
		if err != nil {
			return refuse("the naming JWT does not parse")
		}
		cnf, _ := claims["cnf"].(map[string]any)
		named, err := jose.JWKFrom(cnf["jwk"])
		if err != nil || !named.Same(s.JWK) {
			return refuse("the naming JWT does not name this key")
		}
		return nil
	}
	return refuse("an ephemeral key signs with jwt or jkt-jwt, not %q", h.Scheme)
}

// agentToken checks that a token presented with the ephemeral key is the identity's own agent
// token: bound to this key (cnf.jwk), issued by its provider (iss), for its agent (sub). The
// signature is the provider's to make and the resource's to verify; checking iss and sub here
// stops a taken-over caller from presenting a token from another provider, which names the same
// key under another agent identifier (formal/aauth.spthy, lemma own_identity_only).
func agentToken(s Signing, token string) error {
	_, claims, _, _, err := jose.Parse(token)
	if err != nil {
		return refuse("the agent token does not parse")
	}
	cnf, _ := claims["cnf"].(map[string]any)
	j, err := jose.JWKFrom(cnf["jwk"])
	if err != nil || !j.Same(s.JWK) {
		return refuse("the token is not bound to this key (cnf.jwk)")
	}
	a := s.Identity.AAuth
	if a.Agent == "" {
		return refuse("identity %s has no agent identifier (not enrolled)", s.Identity.Name)
	}
	if iss, _ := claims["iss"].(string); strings.TrimSuffix(iss, "/") != strings.TrimSuffix(a.Provider, "/") {
		return refuse("the token's iss %q is not identity %s's provider %s", iss, s.Identity.Name, a.Provider)
	}
	if sub, _ := claims["sub"].(string); sub != a.Agent {
		return refuse("the token's sub %q is not identity %s's agent %s", sub, s.Identity.Name, a.Agent)
	}
	return nil
}

// --- oauth ---------------------------------------------------------------------------------------

func clientAssertion(s Signing, header, claims map[string]any) (map[string]any, error) {
	cfg := s.Identity.OAuth[s.KeyName]
	if cfg == nil || cfg.ClientID == "" {
		return nil, refuse("key %s has no OAuth client config", s.KeyName)
	}
	if len(cfg.Issuers) == 0 {
		return nil, refuse("key %s has no issuers; an assertion's aud must be the authorization server's issuer (RFC 10070): agentkey oauth set %s %s --issuer URL", s.KeyName, s.Identity.Name, s.KeyName)
	}
	if t, ok := header["typ"]; ok && t != TypClientAuth {
		return nil, refuse("a client assertion's typ is %s", TypClientAuth)
	}
	if claims["iss"] != cfg.ClientID || claims["sub"] != cfg.ClientID {
		return nil, refuse("iss and sub must both be the client_id %q", cfg.ClientID)
	}
	// RFC 10070: aud is the issuer identifier of the server, as its sole value. An issuer, and not
	// a token endpoint taken from server metadata, is what stops audience injection.
	aud, ok := claims["aud"].(string)
	if !ok {
		return nil, refuse("aud must be a single issuer identifier (a string)")
	}
	if !contains(cfg.Issuers, aud) {
		return nil, refuse("aud %q is not an issuer of client %s", aud, cfg.ClientID)
	}
	exp, ok := jose.NumericDate(claims, "exp")
	if !ok {
		return nil, refuse("exp is required")
	}
	maxTTL := cfg.MaxLifetime.Duration
	if maxTTL <= 0 {
		maxTTL = DefaultOAuthMaxTTL
	}
	if d := time.Unix(exp, 0).Sub(s.Now); d <= 0 || d > maxTTL+ClockSkew {
		return nil, refuse("exp must be in the next %s", maxTTL)
	}
	if iat, ok := jose.NumericDate(claims, "iat"); ok && absDur(time.Unix(iat, 0).Sub(s.Now)) > ClockSkew {
		return nil, refuse("iat is not now")
	}
	if nbf, ok := jose.NumericDate(claims, "nbf"); ok && time.Unix(nbf, 0).After(s.Now.Add(ClockSkew)) {
		return nil, refuse("nbf is in the future")
	}
	if err := jti(claims); err != nil {
		return nil, err
	}
	return map[string]any{"typ": TypClientAuth, "kid": s.JWK.Thumbprint()}, nil
}

// --- dpop ----------------------------------------------------------------------------------------

func dpopProof(s Signing, header, claims map[string]any) (map[string]any, error) {
	cfg := s.Identity.DPoP[s.KeyName]
	if cfg == nil || len(cfg.Origins) == 0 {
		return nil, refuse("key %s has no DPoP origins configured", s.KeyName)
	}
	if header["typ"] != TypDPoP {
		return nil, refuse("a DPoP proof's typ is %s", TypDPoP)
	}
	if err := ownJWK(s, header); err != nil {
		return nil, err
	}
	if err := onlyClaims(claims, "htm", "htu", "iat", "jti", "ath", "nonce"); err != nil {
		return nil, err
	}
	htm, _ := claims["htm"].(string)
	if htm == "" || htm != strings.ToUpper(htm) {
		return nil, refuse("htm must be an HTTP method")
	}
	htu, _ := claims["htu"].(string)
	u, err := url.Parse(htu)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, refuse("htu must be an absolute URL without query or fragment")
	}
	if !contains(lower(cfg.Origins), strings.ToLower(u.Scheme+"://"+u.Host)) {
		return nil, refuse("htu origin %s is not allowed", u.Scheme+"://"+u.Host)
	}
	iat, ok := jose.NumericDate(claims, "iat")
	if !ok || absDur(time.Unix(iat, 0).Sub(s.Now)) > ClockSkew {
		return nil, refuse("iat must be now")
	}
	if err := jti(claims); err != nil {
		return nil, err
	}
	for _, k := range []string{"ath", "nonce"} {
		if v, ok := claims[k]; ok {
			if _, isStr := v.(string); !isStr {
				return nil, refuse("%s must be a string", k)
			}
		}
	}
	return map[string]any{"typ": TypDPoP, "jwk": s.JWK.AsMap()}, nil
}

// --- helpers -------------------------------------------------------------------------------------

func ownJWK(s Signing, header map[string]any) error {
	if v, ok := header["jwk"]; ok {
		j, err := jose.JWKFrom(v)
		if err != nil || !j.Same(s.JWK) {
			return refuse("header jwk must be this key")
		}
	}
	for k := range header {
		if k != "typ" && k != "jwk" && k != "alg" {
			return refuse("header parameter %q is not allowed", k)
		}
	}
	return nil
}

func onlyClaims(claims map[string]any, allowed ...string) error {
	for k := range claims {
		if !contains(allowed, k) {
			return refuse("claim %q is not allowed", k)
		}
	}
	return nil
}

func window(now time.Time, claims map[string]any) (iat, exp time.Time, err error) {
	i, ok1 := jose.NumericDate(claims, "iat")
	e, ok2 := jose.NumericDate(claims, "exp")
	if !ok1 || !ok2 {
		return iat, exp, refuse("iat and exp are required")
	}
	iat, exp = time.Unix(i, 0), time.Unix(e, 0)
	if absDur(iat.Sub(now)) > ClockSkew {
		return iat, exp, refuse("iat must be now")
	}
	return iat, exp, nil
}

func jti(claims map[string]any) error {
	if s, _ := claims["jti"].(string); len(s) < 8 {
		return refuse("a jti of at least 8 characters is required")
	}
	return nil
}

func holds(s Signing, purpose string, j jose.JWK) bool {
	if s.Held == nil {
		return false
	}
	for _, h := range s.Held(purpose) {
		if h.Same(j) {
			return true
		}
	}
	return false
}

func sameURL(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Scheme == ub.Scheme && strings.EqualFold(ua.Host, ub.Host) &&
		ua.Path == ub.Path && ua.RawQuery == ub.RawQuery
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func lower(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = strings.ToLower(strings.TrimSuffix(s, "/"))
	}
	return out
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
