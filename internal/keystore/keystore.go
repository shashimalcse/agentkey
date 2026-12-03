// Package keystore creates and opens an identity's private keys. Every key is a crypto.Signer
// named by a key URI; private key material stays in its store:
//
//   - file (softkms:path=…): a PKCS#8 PEM file, 0600, through go.step.sm/crypto/kms/softkms;
//   - secure-enclave (agentkey-se:path=…): a macOS Secure Enclave key, through the agentkey-se
//     helper (se.go); the file holds only a device-bound handle.
package keystore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/shashimalcse/agentkey/internal/jose"
	"go.step.sm/crypto/kms/apiv1"
	"go.step.sm/crypto/kms/softkms"
)

// Store names.
const (
	StoreFile = "file"
)

// Algorithms (fully specified, as AAuth requires).
const (
	AlgEd25519 = "Ed25519"
	AlgES256   = "ES256"
)

// Created is a new key: where it lives and its public half.
type Created struct {
	URI       string
	Store     string
	Alg       string
	Hardware  bool
	Signer    crypto.Signer
	PublicJWK map[string]any
}

// Generate makes a key in memory (Ed25519 or ES256).
func Generate(alg string) (crypto.Signer, error) {
	switch alg {
	case AlgEd25519, "":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case AlgES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, fmt.Errorf("unsupported algorithm %q", alg)
}

// CreateFile writes a new key to dir/<name>.pem (0600) and returns it. It never overwrites.
func CreateFile(dir, name, alg string) (*Created, error) {
	if alg == "" {
		alg = AlgEd25519
	}
	priv, err := Generate(alg)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name+".pem")
	if err := writeKey(path, priv); err != nil {
		return nil, err
	}
	return created(FileURI(path), alg, priv)
}

// AdoptFile moves an existing PEM key file (PKCS#8, as the Python and Go aauthd wrote) to
// dir/<name>.pem and returns it. The source must not be in use.
func AdoptFile(src, dir, name string) (*Created, error) {
	dst := filepath.Join(dir, name+".pem")
	if _, err := os.Stat(dst); err == nil {
		return nil, fmt.Errorf("%s already exists", dst)
	}
	signer, err := Open(FileURI(src))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	if err := os.Rename(src, dst); err != nil { // same file system: never a second copy on disk
		return nil, err
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return nil, err
	}
	alg, err := algOf(signer.Public())
	if err != nil {
		return nil, err
	}
	return created(FileURI(dst), alg, signer)
}

// Open returns the signer a key URI names.
func Open(uri string) (crypto.Signer, error) {
	switch scheme(uri) {
	case "softkms":
		km, err := softkms.New(context.Background(), apiv1.Options{})
		if err != nil {
			return nil, err
		}
		return km.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: uri})
	case seScheme:
		return openSE(uri)
	default:
		return nil, fmt.Errorf("key store %q is not supported yet", scheme(uri))
	}
}

// Delete removes a key from its store.
func Delete(uri string) error {
	switch scheme(uri) {
	case "softkms", seScheme: // a Secure Enclave key has no other copy: removing its handle destroys it
		err := os.Remove(filePath(uri))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	default:
		return fmt.Errorf("key store %q is not supported yet", scheme(uri))
	}
}

// Rename gives a file or Secure Enclave key's file a new base name in the same folder and
// returns its new URI. It never overwrites.
func Rename(uri, name string) (string, error) {
	sc := scheme(uri)
	if sc != "softkms" && sc != seScheme {
		return "", fmt.Errorf("key store %q keeps no file", sc)
	}
	old := filePath(uri)
	dst := filepath.Join(filepath.Dir(old), name+filepath.Ext(old))
	if _, err := os.Stat(dst); err == nil {
		return "", fmt.Errorf("%s already exists", dst)
	}
	if err := os.Rename(old, dst); err != nil {
		return "", err
	}
	if sc == seScheme {
		return SEURI(dst), nil
	}
	return FileURI(dst), nil
}

// FileURI is the softkms URI of a key file.
func FileURI(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return "softkms:path=" + url.PathEscape(abs)
}

// PublicJWK is a public key's JWK (with its fully specified alg) as a map, for identity.toml.
func PublicJWK(pub crypto.PublicKey) (map[string]any, error) {
	j, err := jose.PublicJWK(pub)
	if err != nil {
		return nil, err
	}
	return j.AsMap(), nil
}

func created(uri, alg string, s crypto.Signer) (*Created, error) {
	jwk, err := PublicJWK(s.Public())
	if err != nil {
		return nil, err
	}
	return &Created{URI: uri, Store: StoreFile, Alg: alg, Signer: s, PublicJWK: jwk}, nil
}

func algOf(pub crypto.PublicKey) (string, error) {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		return AlgEd25519, nil
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P256() {
			return AlgES256, nil
		}
	}
	return "", fmt.Errorf("unsupported key type %T (AAuth uses Ed25519 or P-256)", pub)
}

func writeKey(path string, k crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func scheme(uri string) string {
	s, _, _ := strings.Cut(uri, ":")
	return strings.ToLower(s)
}

func filePath(uri string) string {
	_, rest, _ := strings.Cut(uri, ":")
	for _, part := range strings.Split(rest, ";") {
		if v, ok := strings.CutPrefix(part, "path="); ok {
			if p, err := url.PathUnescape(v); err == nil {
				return p
			}
			return v
		}
	}
	return rest
}
