// Package httpsig signs HTTP requests with RFC 9421 HTTP Message Signatures, in the profile
// AAuth uses (draft-hardt-oauth-aauth-protocol-11 §11.3, draft-hardt-httpbis-signature-key-09):
//
//   - one signature, label "sig", with only the `created` parameter (no alg, no keyid: the
//     Signature-Key header identifies the key);
//   - covered: @method @authority @path signature-key; authorization when it carries an AAuth
//     token; content-digest and content-type when there is a body; @query when there is one;
//     then any further components the caller asks for;
//   - Content-Digest (RFC 9530) with SHA-256, always computed here from the exact body;
//   - Ed25519, or ES256 as raw r‖s (RFC 9421 §3.3.4, §3.3.6).
package httpsig

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/sfv"
)

// Label is the signature label.
const Label = "sig"

// Header names.
const (
	HeaderSignature      = "Signature"
	HeaderSignatureInput = "Signature-Input"
	HeaderSignatureKey   = "Signature-Key"
	HeaderContentDigest  = "Content-Digest"
)

// OwnHeaders are computed here; a caller's copies are dropped.
var OwnHeaders = []string{HeaderSignature, HeaderSignatureInput, HeaderSignatureKey, HeaderContentDigest}

// Message is the request to sign: the exact method, URL, headers and body the client will send.
type Message struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// Signature-Key schemes (signature-key §3).
const (
	SchemeHWK    = "hwk"     // the public key inline
	SchemeJWT    = "jwt"     // a JWT whose cnf.jwk is the signing key
	SchemeJKTJWT = "jkt-jwt" // a naming JWT from a durable key, naming the signing key
)

// SignatureKeyHWK is the hwk member for jwk: kty, crv, x (y), alg, as strings.
func SignatureKeyHWK(j jose.JWK) string {
	v := Label + "=hwk;kty=" + sfv.MustString(j.Kty) + ";crv=" + sfv.MustString(j.Crv) + ";x=" + sfv.MustString(j.X)
	if j.Y != "" {
		v += ";y=" + sfv.MustString(j.Y)
	}
	return v + ";alg=" + sfv.MustString(j.Alg)
}

// SignatureKeyJWT is a jwt or jkt-jwt member carrying token.
func SignatureKeyJWT(scheme, token string) (string, error) {
	s, err := sfv.String(token)
	if err != nil {
		return "", err
	}
	return Label + "=" + scheme + ";jwt=" + s, nil
}

// ContentDigest is the RFC 9530 Content-Digest value of body.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// Covered returns the components a signature of m covers, given extra ones to add.
func Covered(m Message, extra []string) []string {
	h := canonical(m.Headers)
	c := []string{"@method", "@authority", "@path", "signature-key"}
	if strings.HasPrefix(h["authorization"], "AAuth ") {
		c = append(c, "authorization")
	}
	if len(m.Body) > 0 {
		c = append(c, "content-digest")
		if h["content-type"] != "" {
			c = append(c, "content-type")
		}
	}
	if u, err := url.Parse(m.URL); err == nil && u.RawQuery != "" {
		c = append(c, "@query")
	}
	for _, e := range extra {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" && !slices.Contains(c, e) {
			c = append(c, e)
		}
	}
	return c
}

// Sign signs m with key, presenting signatureKey (a Signature-Key member value), and returns the
// headers to add: Signature-Key, Signature-Input, Signature, and Content-Digest when there is a
// body.
func Sign(key crypto.Signer, m Message, signatureKey string, extra []string, now time.Time) (map[string]string, error) {
	headers := map[string]string{}
	for k, v := range m.Headers {
		if !slices.ContainsFunc(OwnHeaders, func(h string) bool { return strings.EqualFold(h, k) }) {
			headers[k] = v
		}
	}
	headers[HeaderSignatureKey] = signatureKey
	out := map[string]string{HeaderSignatureKey: signatureKey}
	if len(m.Body) > 0 {
		d := ContentDigest(m.Body)
		headers[HeaderContentDigest] = d
		out[HeaderContentDigest] = d
	}
	signed := Message{Method: m.Method, URL: m.URL, Headers: headers, Body: m.Body}
	components := Covered(signed, extra)
	params := Params(components, now.Unix())
	base, err := Base(signed, components, params)
	if err != nil {
		return nil, err
	}
	sig, err := jose.SignRaw(key, []byte(base))
	if err != nil {
		return nil, err
	}
	out[HeaderSignatureInput] = Label + "=" + params
	out[HeaderSignature] = Label + "=" + sfv.ByteSequence(sig)
	return out, nil
}

// Params serializes the signature parameters: ("c1" "c2" ...);created=N.
func Params(components []string, created int64) string {
	quoted := make([]string, len(components))
	for i, c := range components {
		quoted[i] = strconv.Quote(c)
	}
	return "(" + strings.Join(quoted, " ") + ");created=" + strconv.FormatInt(created, 10)
}

// Base builds the RFC 9421 signature base (§2.5).
func Base(m Message, components []string, params string) (string, error) {
	u, err := url.Parse(m.URL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("httpsig: bad URL %q", m.URL)
	}
	h := canonical(m.Headers)
	var b strings.Builder
	for _, c := range components {
		var v string
		switch c {
		case "@method":
			v = strings.ToUpper(m.Method)
		case "@authority":
			v = authority(u)
		case "@path":
			v = u.EscapedPath()
			if v == "" {
				v = "/"
			}
		case "@query":
			v = "?" + u.RawQuery
		case "@scheme":
			v = strings.ToLower(u.Scheme)
		case "@target-uri":
			v = u.String()
		default:
			if strings.HasPrefix(c, "@") {
				return "", fmt.Errorf("httpsig: unsupported derived component %s", c)
			}
			var ok bool
			if v, ok = h[c]; !ok {
				return "", fmt.Errorf("httpsig: covered header %s is not in the request", c)
			}
		}
		b.WriteString(strconv.Quote(c) + ": " + v + "\n")
	}
	b.WriteString(`"@signature-params": ` + params)
	return b.String(), nil
}

// authority is the URL's host[:port] exactly as the client sends it in Host. RFC 9421 §2.2.3 asks
// signers to normalize it, but verifiers (aauth-go through yaronf/httpsign among them) rebuild
// @authority from the Host header they receive, so what is signed must be what is sent. Callers
// pass the URL they will send.
func authority(u *url.URL) string { return u.Host }

// canonical lowercases header names and trims values (RFC 9421 §2.1).
func canonical(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	return out
}

// ErrNoSignatureKey means a member value is not a Signature-Key member for our label.
var ErrNoSignatureKey = errors.New("httpsig: not a Signature-Key member for label sig")

// ParseSignatureKey reads a Signature-Key value: scheme and its string parameters.
func ParseSignatureKey(v string) (scheme string, params map[string]string, err error) {
	d, err := sfv.ParseDictionary(v)
	if err != nil {
		return "", nil, err
	}
	m, ok := d.Get(Label)
	it, isItem := m.(sfv.Item)
	tok, isTok := it.Value.(sfv.Token)
	if !ok || !isItem || !isTok {
		return "", nil, ErrNoSignatureKey
	}
	params = map[string]string{}
	for _, p := range it.Params {
		if s, ok := p.Value.(string); ok {
			params[p.Key] = s
		}
	}
	return string(tok), params, nil
}
