package keystore

// The secure-enclave store: keys created inside the macOS Secure Enclave by the agentkey-se helper
// (Swift, CryptoKit). The identity folder holds only the key's handle, an encrypted blob that this
// Mac's Secure Enclave alone can use. Every signature runs the helper; P-256 (ES256) only.
//
// The helper is found at $AGENTKEY_SE, else next to the agentkey binary, else on PATH.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/shashimalcse/agentkey/internal/jose"
)

// StoreSecureEnclave is the store name; its URIs are agentkey-se:path=<handle file>.
const (
	StoreSecureEnclave = "secure-enclave"
	seScheme           = "agentkey-se"
	seHelperName       = "agentkey-se"
)

// HelperTimeout bounds one helper run (longer than a Touch ID prompt usually takes).
var HelperTimeout = 60 * time.Second

// SEHelper is the path of the agentkey-se helper, or "" when there is none.
func SEHelper() string {
	if p := os.Getenv("AGENTKEY_SE"); p != "" {
		return p
	}
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), seHelperName)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(seHelperName); err == nil {
		return p
	}
	return ""
}

// SEAvailable reports whether Secure Enclave keys can be created here, and why not.
func SEAvailable() (bool, string) {
	helper := SEHelper()
	if helper == "" {
		return false, "the agentkey-se helper is not installed"
	}
	var info struct {
		Available bool `json:"available"`
	}
	if err := runHelper(helper, nil, &info, "info"); err != nil {
		return false, err.Error()
	}
	if !info.Available {
		return false, "this Mac has no Secure Enclave"
	}
	return true, ""
}

// CreateSE creates a Secure Enclave key whose handle is dir/<name>.se. With userPresence, every
// signature asks for Touch ID (or the login password).
func CreateSE(dir, name string, userPresence bool) (*Created, error) {
	helper := SEHelper()
	if helper == "" {
		return nil, errors.New("the agentkey-se helper is not installed")
	}
	path, err := filepath.Abs(filepath.Join(dir, name+".se"))
	if err != nil {
		return nil, err
	}
	args := []string{"create", "--out", path}
	if userPresence {
		args = append(args, "--user-presence")
	}
	var out struct {
		PublicJWK jose.JWK `json:"public_jwk"`
	}
	if err := runHelper(helper, nil, &out, args...); err != nil {
		return nil, err
	}
	signer, err := openSE(SEURI(path))
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	if got, _ := jose.PublicJWK(signer.Public()); !got.Same(out.PublicJWK) {
		os.Remove(path)
		return nil, errors.New("agentkey-se: the new key's public key does not match")
	}
	return &Created{URI: SEURI(path), Store: StoreSecureEnclave, Alg: AlgES256, Hardware: true, Signer: signer,
		PublicJWK: out.PublicJWK.AsMap()}, nil
}

// SEURI is the URI of a Secure Enclave key handle.
func SEURI(path string) string { return seScheme + ":path=" + path }

// seSigner is a crypto.Signer whose private key is in the Secure Enclave.
type seSigner struct {
	helper, path string
	pub          crypto.PublicKey
}

func openSE(uri string) (crypto.Signer, error) {
	helper := SEHelper()
	if helper == "" {
		return nil, errors.New("the agentkey-se helper is not installed")
	}
	path := filePath(uri)
	var out struct {
		PublicJWK jose.JWK `json:"public_jwk"`
	}
	if err := runHelper(helper, nil, &out, "public", "--key", path); err != nil {
		return nil, err
	}
	pub, err := out.PublicJWK.PublicKey()
	if err != nil {
		return nil, err
	}
	return &seSigner{helper: helper, path: path, pub: pub}, nil
}

func (s *seSigner) Public() crypto.PublicKey { return s.pub }

// Sign signs a SHA-256 digest and returns ASN.1 DER, as crypto.Signer requires for ECDSA.
func (s *seSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("agentkey-se: signs SHA-256 digests only")
	}
	var out struct {
		Signature string `json:"signature"`
	}
	stdin := []byte(base64.StdEncoding.EncodeToString(digest))
	if err := runHelper(s.helper, stdin, &out, "sign", "--key", s.path); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Signature)
}

// runHelper runs the helper and decodes its JSON answer (or its {"error", "code"}).
func runHelper(helper string, stdin []byte, out any, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), HelperTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, helper, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return fmt.Errorf("agentkey-se %s: timed out after %s", args[0], HelperTimeout)
	}
	var fail struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(stdout.Bytes(), &fail) == nil && fail.Error != "" {
		return fmt.Errorf("agentkey-se %s: %s (%s)", args[0], fail.Error, fail.Code)
	}
	if runErr != nil {
		return fmt.Errorf("agentkey-se %s: %v %s", args[0], runErr, bytes.TrimSpace(stderr.Bytes()))
	}
	if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
		return fmt.Errorf("agentkey-se %s: bad answer: %v", args[0], err)
	}
	return nil
}
