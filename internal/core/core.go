// Package core is agentkey's protocol-neutral core: identities, their keys (persistent stores and
// the in-memory store), and the two signing formats, JWS and HTTP message signatures, each
// checked against the key's policy before anything is signed.
//
// Modules (AAuth, OAuth, DPoP) and clients reach keys only through Core's methods, so the same
// policy applies to all of them. Identities are read from disk on first use and again whenever
// identity.toml or clients.json changes.
package core

import (
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shashimalcse/agentkey/internal/httpsig"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/keystore"
	"github.com/shashimalcse/agentkey/internal/policy"
)

// Stores.
const StoreMemory = "memory"

// MaxMemoryKeys per identity; creating one more drops the oldest.
const MaxMemoryKeys = 16

// ErrNoKey means the identity has no key of that name.
var ErrNoKey = errors.New("no such key")

// Core holds the identities under one data dir.
type Core struct {
	Identities string
	Now        func() time.Time

	mu      sync.Mutex
	entries map[string]*entry
	memory  map[string]map[string]*memKey // identity -> key name -> key
}

type entry struct {
	id      *identity.Identity
	clients map[string]identity.Client
	stamp   string
	signers map[string]crypto.Signer // persistent keys by URI, opened on first use
}

type memKey struct {
	purpose string
	signer  crypto.Signer
	jwk     jose.JWK
	created time.Time
}

// New returns a Core for an identities folder.
func New(identities string) *Core { return &Core{Identities: identities, Now: time.Now} }

// KeyView is a key's public description.
type KeyView struct {
	Name      string   `json:"name"`
	Purpose   string   `json:"purpose"`
	Store     string   `json:"store"`
	Alg       string   `json:"alg"`
	Hardware  bool     `json:"hardware"`
	PublicJWK jose.JWK `json:"public_jwk"`
}

// HTTPRequest is a request to sign as an HTTP message.
type HTTPRequest struct {
	Message    httpsig.Message
	Scheme     string   // hwk, jwt, jkt-jwt
	JWT        string   // for jwt and jkt-jwt
	Components []string // extra covered components
}

// Identity returns the identity and its clients, reloading them when their files changed.
func (c *Core) Identity(name string) (*identity.Identity, map[string]identity.Client, error) {
	e, err := c.entry(name)
	if err != nil {
		return nil, nil, err
	}
	return e.id, e.clients, nil
}

// Keys lists the identity's keys, persistent and in memory.
func (c *Core) Keys(name string) ([]KeyView, error) {
	e, err := c.entry(name)
	if err != nil {
		return nil, err
	}
	var out []KeyView
	for kn, k := range e.id.Keys {
		j, err := jose.JWKFrom(k.PublicJWK)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", kn, err)
		}
		out = append(out, KeyView{Name: kn, Purpose: k.Purpose, Store: k.Store, Alg: k.Alg, Hardware: k.Hardware, PublicJWK: j})
	}
	c.mu.Lock()
	for kn, m := range c.memory[name] {
		out = append(out, KeyView{Name: kn, Purpose: m.purpose, Store: StoreMemory, Alg: m.jwk.Alg, PublicJWK: m.jwk})
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// CreateMemoryKey creates an in-memory key (gone when the daemon stops). Only aauth-ephemeral
// keys live in memory: they sign requests and are named by the durable key.
func (c *Core) CreateMemoryKey(name, purpose string) (KeyView, error) {
	if purpose != identity.PurposeAAuthEphemeral {
		return KeyView{}, &policy.RefusedError{Reason: "only aauth-ephemeral keys are created in memory"}
	}
	if _, err := c.entry(name); err != nil {
		return KeyView{}, err
	}
	created, err := keystore.Generate(jose.AlgEd25519)
	if err != nil {
		return KeyView{}, err
	}
	j, err := jose.PublicJWK(created.Public())
	if err != nil {
		return KeyView{}, err
	}
	raw := make([]byte, 6)
	rand.Read(raw)
	kn := "eph-" + hex.EncodeToString(raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.memory == nil {
		c.memory = map[string]map[string]*memKey{}
	}
	keys := c.memory[name]
	if keys == nil {
		keys = map[string]*memKey{}
		c.memory[name] = keys
	}
	if len(keys) >= MaxMemoryKeys {
		oldest := ""
		for n, k := range keys {
			if oldest == "" || k.created.Before(keys[oldest].created) {
				oldest = n
			}
		}
		delete(keys, oldest)
	}
	keys[kn] = &memKey{purpose: purpose, signer: created, jwk: j, created: c.Now()}
	return KeyView{Name: kn, Purpose: purpose, Store: StoreMemory, Alg: j.Alg, PublicJWK: j}, nil
}

// DeleteMemoryKey forgets an in-memory key.
func (c *Core) DeleteMemoryKey(name, key string) {
	c.mu.Lock()
	delete(c.memory[name], key)
	c.mu.Unlock()
}

// SignJWS signs a JWS with an identity's key, after the key's policy.
func (c *Core) SignJWS(name, key string, header, claims map[string]any) (string, error) {
	s, signer, err := c.signing(name, key)
	if err != nil {
		return "", err
	}
	if header == nil {
		header = map[string]any{}
	}
	h, err := policy.JWS(s, header, claims)
	if err != nil {
		return "", err
	}
	return jose.Sign(signer, h, claims)
}

// SignHTTP signs an HTTP message with an identity's key, after the key's policy. It returns the
// headers to add.
func (c *Core) SignHTTP(name, key string, r HTTPRequest) (map[string]string, error) {
	s, signer, err := c.signing(name, key)
	if err != nil {
		return nil, err
	}
	if err := policy.HTTPMessage(s, policy.HTTP{Message: r.Message, Scheme: r.Scheme, JWT: r.JWT}); err != nil {
		return nil, err
	}
	var sigKey string
	switch r.Scheme {
	case httpsig.SchemeHWK:
		sigKey = httpsig.SignatureKeyHWK(s.JWK)
	case httpsig.SchemeJWT, httpsig.SchemeJKTJWT:
		if sigKey, err = httpsig.SignatureKeyJWT(r.Scheme, r.JWT); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown Signature-Key scheme %q", r.Scheme)
	}
	return httpsig.Sign(signer, r.Message, sigKey, r.Components, c.Now())
}

// signing resolves a key and builds its policy context.
func (c *Core) signing(name, key string) (policy.Signing, crypto.Signer, error) {
	e, err := c.entry(name)
	if err != nil {
		return policy.Signing{}, nil, err
	}
	s := policy.Signing{Identity: e.id, KeyName: key, Now: c.Now(), Held: func(purpose string) []jose.JWK {
		return c.held(e, name, purpose)
	}}
	c.mu.Lock()
	m := c.memory[name][key]
	c.mu.Unlock()
	if m != nil {
		s.Purpose, s.JWK = m.purpose, m.jwk
		return s, m.signer, nil
	}
	k := e.id.Keys[key]
	if k == nil {
		return s, nil, fmt.Errorf("%w %q in identity %s", ErrNoKey, key, name)
	}
	j, err := jose.JWKFrom(k.PublicJWK)
	if err != nil {
		return s, nil, fmt.Errorf("key %s: %w", key, err)
	}
	signer, err := c.open(e, k.URI)
	if err != nil {
		return s, nil, fmt.Errorf("key %s: %w", key, err)
	}
	if got, err := jose.PublicJWK(signer.Public()); err != nil || !got.Same(j) {
		return s, nil, fmt.Errorf("key %s: the store holds a different key than identity.toml records", key)
	}
	s.Purpose, s.JWK = k.Purpose, j
	return s, signer, nil
}

func (c *Core) held(e *entry, name, purpose string) []jose.JWK {
	var out []jose.JWK
	for _, k := range e.id.Keys {
		if k.Purpose == purpose {
			if j, err := jose.JWKFrom(k.PublicJWK); err == nil {
				out = append(out, j)
			}
		}
	}
	c.mu.Lock()
	for _, m := range c.memory[name] {
		if m.purpose == purpose {
			out = append(out, m.jwk)
		}
	}
	c.mu.Unlock()
	return out
}

func (c *Core) open(e *entry, uri string) (crypto.Signer, error) {
	c.mu.Lock()
	s := e.signers[uri]
	c.mu.Unlock()
	if s != nil {
		return s, nil
	}
	s, err := keystore.Open(uri)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	e.signers[uri] = s
	c.mu.Unlock()
	return s, nil
}

// entry returns the identity, reloading it when its files changed.
func (c *Core) entry(name string) (*entry, error) {
	if err := identity.ValidateName(name); err != nil {
		return nil, fmt.Errorf("%w: %s", identity.ErrNotFound, name)
	}
	stamp := stampOf(identity.ConfigFiles(identity.Path(c.Identities, name)))
	c.mu.Lock()
	if e := c.entries[name]; e != nil && e.stamp == stamp {
		c.mu.Unlock()
		return e, nil
	}
	c.mu.Unlock()
	id, err := identity.Load(c.Identities, name)
	if err != nil {
		c.mu.Lock()
		delete(c.entries, name)
		delete(c.memory, name) // a retired identity's memory keys go with it
		c.mu.Unlock()
		return nil, err
	}
	clients, err := id.Clients()
	if err != nil {
		return nil, err
	}
	e := &entry{id: id, clients: clients, stamp: stamp, signers: map[string]crypto.Signer{}}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]*entry{}
	}
	c.entries[name] = e
	c.mu.Unlock()
	return e, nil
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
