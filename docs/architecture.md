# Architecture

agentkey has two parts: **agentkeyd**, a background service (one per user, `agentkey serve`), and
the **agentkey** CLI that configures it. Agents talk to agentkeyd over a local
[HTTP API](api.md) on a unix socket.

```
 ┌──────────────────────────── agentkeyd ────────────────────────────┐
 │  API: client token → identity, scope check, audit log             │
 │                                                                   │
 │  modules        AAuth (enroll, refresh, sign requests, challenges) │
 │                 OAuth (client assertions, JWKS)                    │
 │                                                                   │
 │  core           JWS signer        RFC 9421 HTTP message signer    │
 │                 └───────── policy for the key's purpose ─────────┘ │
 │                                                                   │
 │  key stores     secure-enclave    file    memory                  │
 └───────────────────────────────────────────────────────────────────┘
```

Modules only build messages and talk to servers; every signature goes through the core and its
policy. A client that signs through the core directly is bound by the same policies as a module.

## Identities

An **identity** is one agent: its keys, its protocol settings and the clients allowed to use it.
Identities share nothing. Each lives in its own folder:

| File | Contents |
|---|---|
| `identity.toml` | Keys (store URI, purpose, algorithm, public JWK), AAuth provider, agent and servers, OAuth and DPoP settings. No private key |
| `<key>.se` | A Secure Enclave key's handle (0600) |
| `<key>.pem` | A file key, PKCS#8 PEM (0600) |
| `clients.json` | Client names, SHA-256 hashes of their tokens, scopes |
| `audit.log` | One line per API call: time, client, process ID, operation, outcome |

Identities live under the data directory: `~/Library/Application Support/agentkey` on macOS,
`$XDG_DATA_HOME/agentkey` on Linux, `%LOCALAPPDATA%\agentkey` on Windows. `AGENTKEY_HOME`
overrides it. The CLI edits these files directly; the daemon notices changes on the next request.

## Key stores

| Store | Where the private key is | Algorithms | Notes |
|---|---|---|---|
| `secure-enclave` | Generated inside the Mac's Secure Enclave; never leaves it. The folder holds a handle only this Mac's Secure Enclave can use | ES256 | Needs the `agentkey-se` helper. Optional Touch ID per signature (`--user-presence`) |
| `file` | A 0600 PKCS#8 file in the identity's folder | Ed25519, ES256 | Portable; can be copied or backed up |
| `memory` | The daemon's memory; gone when it stops | Ed25519 | Only for `aauth-ephemeral` keys, at most 16 per identity |

`--store auto`, the default, uses the Secure Enclave when the helper is installed and the Mac has
one, and a file otherwise. A Secure Enclave key can't be exported or imported: if the Mac is lost,
create a new key and register it again.

The helper, `agentkey-se`, is a small Swift program using CryptoKit. It needs no code signing or
Apple developer account. agentkey finds it through `$AGENTKEY_SE`, next to the `agentkey` binary,
or on `PATH`.

## Purposes and policies

Every key has one **purpose**, fixed when it's created. The purpose decides which format the key
signs and which policy each signature must pass. Callers send claims or a request; agentkey
builds the protected headers (`alg`, and `jwk` or `kid`) and refuses anything the policy doesn't
allow.

| Purpose | Signs | Policy |
|---|---|---|
| `aauth-durable` | JWS | Naming JWTs only: `typ` `jkt-s256+jwt`, `iss` this key's `urn:jkt:sha-256:` URI, `cnf.jwk` an `aauth-ephemeral` key this identity holds in agentkey, at most 10 minutes, with a `jti` |
| | HTTP message | Enrollment only: `POST` to the identity's provider token endpoint, `Signature-Key` scheme `hwk` |
| `aauth-ephemeral` | HTTP message | Requests to the identity's servers with its own agent token (`iss` its provider, `sub` its agent, `cnf.jwk` this key), scheme `jwt`; or the provider refresh with a naming JWT for this key, scheme `jkt-jwt` |
| `oauth-client` | JWS | Client assertions: `typ` `client-authentication+jwt`, `iss` = `sub` = the configured `client_id`, `aud` one configured issuer as its sole value, `exp` within the maximum lifetime (default 5 minutes), a `jti` |
| `dpop` | JWS | DPoP proofs: `typ` `dpop+jwt`, header `jwk` this key, only `htm`, `htu`, `iat`, `jti`, `ath` and `nonce`, `htu` under an allowed origin, `iat` within 60 seconds |
| `raw` | JWS, HTTP message | Anything. For experiments; the CLI warns when one is created |

The policies are what keep a compromised agent within bounds: it can't make the durable key vouch
for a key it holds, get assertions for another server, or sign proofs for another origin.
[Security model](security.md) explains what this does and doesn't protect.

## Clients and scopes

A **client** is a program allowed to use one identity. `agentkey grant` issues it a random token,
shown once; agentkey stores only its SHA-256 hash. Each client has scopes:

| Scope | Allows |
|---|---|
| `aauth` | The AAuth module: signing requests and handling challenges |
| `oauth` | The OAuth module: client assertions |
| `keys` | The core: listing keys, creating memory keys, signing JWS and HTTP messages with any of the identity's keys, under their policies |
| `dpop` | Reserved for the DPoP module |

Any scope can read the identity's public details and its OAuth JWK Set. `agentkey revoke` removes a
client at once. The CLI uses a separate admin token that can read identity details but never sign.

## Implementation

The binary depends on [`go.step.sm/crypto/kms`](https://pkg.go.dev/go.step.sm/crypto/kms) for
file keys and on a TOML parser. JWS, JWKs and RFC 7638 thumbprints (`internal/jose`), RFC 9421
signatures and `Content-Digest` (`internal/httpsig`), and the subset of RFC 8941 structured fields
they need (`internal/sfv`) are implemented in this repository. Independent implementations are
used only in tests, to verify what agentkey signs.

| Package | Role |
|---|---|
| `cmd/agentkey` | CLI and daemon entry point |
| `internal/server` | Local API, client authentication, audit |
| `internal/core` | Identities, keys and signing; applies policies |
| `internal/policy` | One checker per purpose |
| `internal/modules/aauth`, `internal/modules/oauth` | Protocol modules |
| `internal/keystore` | File, memory and Secure Enclave stores |
| `internal/identity` | `identity.toml`, clients, audit log |
| `internal/jose`, `internal/httpsig`, `internal/sfv` | Signature formats |
| `helpers/se` | The Secure Enclave helper (Swift) |
| `formal` | Tamarin models |
