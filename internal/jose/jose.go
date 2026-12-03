// Package jose is the small part of JOSE agentkey needs: compact JWS signed by a crypto.Signer
// (Ed25519 and ES256, with fully specified algorithm names), public JWKs, and RFC 7638
// thumbprints.
//
// ECDSA signers (hardware ones included) return ASN.1 DER; JWS and RFC 9421 use the raw r‖s form
// (RFC 7518 §3.4), so Sign converts.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Algorithms (fully specified, as AAuth requires; "EdDSA" is never used).
const (
	AlgEd25519 = "Ed25519"
	AlgES256   = "ES256"
)

// B64 is base64url without padding.
var B64 = base64.RawURLEncoding

// JWK is a public key: OKP/Ed25519 or EC/P-256.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
	Alg string `json:"alg,omitempty"`
}

// PublicJWK is pub's JWK with its fully specified alg.
func PublicJWK(pub crypto.PublicKey) (JWK, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return JWK{Kty: "OKP", Crv: "Ed25519", X: B64.EncodeToString(k), Alg: AlgEd25519}, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return JWK{}, errors.New("jose: only P-256 ECDSA keys are supported")
		}
		b, err := k.Bytes() // 0x04 || X || Y
		if err != nil {
			return JWK{}, err
		}
		return JWK{Kty: "EC", Crv: "P-256", X: B64.EncodeToString(b[1:33]), Y: B64.EncodeToString(b[33:65]), Alg: AlgES256}, nil
	}
	return JWK{}, fmt.Errorf("jose: unsupported key type %T", pub)
}

// PublicKey converts the JWK back to a Go public key.
func (j JWK) PublicKey() (crypto.PublicKey, error) {
	switch {
	case j.Kty == "OKP" && j.Crv == "Ed25519":
		x, err := B64.DecodeString(j.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("jose: bad Ed25519 x")
		}
		return ed25519.PublicKey(x), nil
	case j.Kty == "EC" && j.Crv == "P-256":
		x, errx := B64.DecodeString(j.X)
		y, erry := B64.DecodeString(j.Y)
		if errx != nil || erry != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("jose: bad P-256 coordinates")
		}
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	}
	return nil, fmt.Errorf("jose: unsupported JWK %s/%s", j.Kty, j.Crv)
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint (base64url): a hash of the required members
// in lexical order.
func (j JWK) Thumbprint() string {
	var canon string
	if j.Kty == "EC" {
		canon = fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, j.Crv, j.Kty, j.X, j.Y)
	} else {
		canon = fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q}`, j.Crv, j.Kty, j.X)
	}
	sum := sha256.Sum256([]byte(canon))
	return B64.EncodeToString(sum[:])
}

// JKTURN is the JWK thumbprint URI naming a key: urn:jkt:sha-256:<thumbprint>.
func (j JWK) JKTURN() string { return "urn:jkt:sha-256:" + j.Thumbprint() }

// Same reports whether two JWKs are the same public key.
func (j JWK) Same(o JWK) bool { return j.Kty == o.Kty && j.Thumbprint() == o.Thumbprint() }

// AsMap is the JWK as a JSON object (for headers and claims).
func (j JWK) AsMap() map[string]any {
	m := map[string]any{"kty": j.Kty, "crv": j.Crv, "x": j.X}
	if j.Y != "" {
		m["y"] = j.Y
	}
	if j.Alg != "" {
		m["alg"] = j.Alg
	}
	return m
}

// JWKFrom reads a JWK from a decoded JSON value (a header's jwk, a claim's cnf.jwk).
func JWKFrom(v any) (JWK, error) {
	var j JWK
	b, err := json.Marshal(v)
	if err != nil {
		return j, err
	}
	if err := json.Unmarshal(b, &j); err != nil || j.Kty == "" || j.X == "" {
		return JWK{}, errors.New("jose: not a JWK")
	}
	return j, nil
}

// AlgFor is the JWS algorithm of a public key.
func AlgFor(pub crypto.PublicKey) (string, error) {
	j, err := PublicJWK(pub)
	return j.Alg, err
}

// SignRaw signs msg as JOSE does: Ed25519 over the message; ES256 over its SHA-256, as raw r‖s.
func SignRaw(key crypto.Signer, msg []byte) ([]byte, error) {
	alg, err := AlgFor(key.Public())
	if err != nil {
		return nil, err
	}
	if alg == AlgEd25519 {
		return key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	digest := sha256.Sum256(msg)
	der, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return DERToRaw(der, 32)
}

// VerifyRaw checks a JOSE signature over msg.
func VerifyRaw(pub crypto.PublicKey, msg, sig []byte) bool {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return false
		}
		digest := sha256.Sum256(msg)
		return ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

// DERToRaw converts an ASN.1 DER ECDSA signature to fixed-length r‖s.
func DERToRaw(der []byte, size int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return nil, fmt.Errorf("jose: ECDSA signature: %w", err)
	}
	if len(rest) != 0 || sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 ||
		len(sig.R.Bytes()) > size || len(sig.S.Bytes()) > size {
		return nil, errors.New("jose: malformed ECDSA signature")
	}
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}

// Sign returns the compact JWS of header and claims, signed by key. header's alg is set from
// the key; a different alg already in header is an error.
func Sign(key crypto.Signer, header, claims map[string]any) (string, error) {
	alg, err := AlgFor(key.Public())
	if err != nil {
		return "", err
	}
	if a, ok := header["alg"]; ok && a != alg {
		return "", fmt.Errorf("jose: header alg %v does not match the key's %s", a, alg)
	}
	h := make(map[string]any, len(header)+1)
	for k, v := range header {
		h[k] = v
	}
	h["alg"] = alg
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := B64.EncodeToString(hb) + "." + B64.EncodeToString(cb)
	sig, err := SignRaw(key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + B64.EncodeToString(sig), nil
}

// Parse splits a compact JWS and decodes its header and claims without verifying it.
func Parse(token string) (header, claims map[string]any, signingInput string, sig []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, "", nil, errors.New("jose: not a compact JWS")
	}
	hb, err1 := B64.DecodeString(parts[0])
	cb, err2 := B64.DecodeString(parts[1])
	sig, err3 := B64.DecodeString(parts[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, nil, "", nil, fmt.Errorf("jose: %w", err)
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, nil, "", nil, fmt.Errorf("jose: header: %w", err)
	}
	if err := json.Unmarshal(cb, &claims); err != nil {
		return nil, nil, "", nil, fmt.Errorf("jose: claims: %w", err)
	}
	return header, claims, parts[0] + "." + parts[1], sig, nil
}

// Verify checks a compact JWS against pub and returns its header and claims.
func Verify(token string, pub crypto.PublicKey) (header, claims map[string]any, err error) {
	header, claims, input, sig, err := Parse(token)
	if err != nil {
		return nil, nil, err
	}
	alg, err := AlgFor(pub)
	if err != nil {
		return nil, nil, err
	}
	if header["alg"] != alg || !VerifyRaw(pub, []byte(input), sig) {
		return nil, nil, errors.New("jose: bad signature")
	}
	return header, claims, nil
}

// NumericDate reads a JWT NumericDate claim (seconds).
func NumericDate(claims map[string]any, name string) (int64, bool) {
	switch v := claims[name].(type) {
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	}
	return 0, false
}
