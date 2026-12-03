# agentkey

An agent's keys, held by a small per-user service. The agent can use its keys but never read
them, and each key can only sign what its purpose allows.

* **agentkeyd** (`agentkey serve`): one background service per user, serving many identities over
  a local socket.
* **agentkey**: the CLI to enroll identities, create keys, grant agents access, and inspect state.

agentkey is protocol-neutral. Its core signs in two formats, **JWS** and **HTTP message
signatures** (RFC 9421), and checks every signature against the key's **policy**. Protocols are
modules on top: AAuth (agent identity and signed requests) and OAuth `private_key_jwt` client
assertions run inside the daemon; DPoP proofs work through the core's JWS signing.

Status: early. Keys live in the macOS Secure Enclave or in files. Planned: a DPoP module, TPM
keys (Linux, Windows), client libraries.

## Quick start

```bash
make install        # agentkey, and on macOS the Secure Enclave helper agentkey-se (needs swiftc)

agentkey aauth enroll my-agent --provider https://ap.example --code <one-time code>
agentkey aauth servers my-agent add https://notes.example/mcp
agentkey grant my-agent --client my-agent --out ./agentkey.token
agentkey start                       # or let an adapter start it on first use
agentkey status
```

The agent then asks agentkeyd to sign each request it sends to `https://notes.example/mcp`, and
sends the request itself.

## Concepts

| | |
|---|---|
| **Identity** | One agent's keys and settings, for example `my-agent`. Identities never share keys |
| **Key** | A private key in a store, named by a URI, with one **purpose** fixed at creation |
| **Store** | Where the private key lives: `secure-enclave` (macOS) or `file` (below) |
| **Purpose** | Which format the key may sign, and the policy checked on every signature (below) |
| **Format** | `jws` (compact JWS) or `http-message` (RFC 9421 with a `Signature-Key` header). agentkey builds what it signs; there is no "sign these bytes" |
| **Module** | A protocol flow built on the core: AAuth and OAuth today |
| **Client** | A program allowed to call an identity, with a token (stored only as a SHA-256 hash) and **scopes** |

## Key stores

| Store | Private key | In the identity folder | Notes |
|---|---|---|---|
| `secure-enclave` | Inside the Mac's Secure Enclave; never leaves it | A device-bound handle (`<key>.se`, 0600) that only this Mac's Secure Enclave can use | ES256 only. Through `agentkey-se`, a small Swift (CryptoKit) helper; works without code signing or a developer account |
| `file` | A PKCS#8 PEM file (`<key>.pem`, 0600) | The key itself | Can be copied; `status` says so |

`--store auto` (the default for `aauth enroll` and `key create`) uses the Secure Enclave when the
helper is installed and the Mac has one, else a file, and says which. `--user-presence` makes every
signature with a Secure Enclave key ask for Touch ID. Deleting a Secure Enclave key deletes its
handle; with no other copy, the key is gone for good.

What a Secure Enclave key protects: it can't be copied to another machine or restored from a
backup. What it doesn't: another program running as the same user can read the handle and ask the
Secure Enclave to sign with it, as it could use a key file. Touch ID per use, or a future signed
build that binds keys to agentkey's own signature, closes that.

The helper is found at `$AGENTKEY_SE`, next to the `agentkey` binary, or on `PATH`.

## Purposes and their policies

| Purpose | Signs | Only when |
|---|---|---|
| `aauth-durable` | JWS | A naming JWT (`typ: jkt-s256+jwt`) whose `cnf.jwk` is an `aauth-ephemeral` key the identity holds **inside agentkey**, `iss` is this key's `urn:jkt:sha-256:` URI, lifetime ≤ 10 min, a `jti` |
| | HTTP message | `POST` to the identity's provider token endpoint, `Signature-Key: hwk` (enrollment) |
| `aauth-ephemeral` | HTTP message | A request to one of the identity's servers with the identity's own agent token (`iss` its provider, `sub` its agent, `cnf.jwk` this key) (`jwt`), or the provider refresh with a naming JWT for this key (`jkt-jwt`). Lives in memory only |
| `oauth-client` | JWS | `typ` `client-authentication+jwt`, `iss = sub =` the configured `client_id`, `aud` one of the key's issuers as its sole value (RFC 10070), `exp` within the maximum lifetime (default 5 min), a `jti` |
| `dpop` | JWS | `typ: dpop+jwt`, header `jwk` = this key, `htu` under an allowed origin with no query or fragment, `iat` now, a `jti` |
| `raw` | Both | Anything. Only for keys created as `raw`; the CLI warns |

So a leaked client token can't make the durable key vouch for a key the attacker holds, mint
assertions for another server, or sign proofs for another origin.

## Commands

| Command | Does |
|---|---|
| `agentkey serve` | Run agentkeyd in the foreground |
| `agentkey start` / `stop` | Run it in the background (log in `<data>/agentkeyd.log`) / stop it |
| `agentkey status [ID] [--json]` | The daemon; each identity's agent, provider, token expiry, servers, keys, clients |
| `agentkey identity create\|list\|show ID` | Manage identities |
| `agentkey key create ID NAME --purpose P [--store S] [--user-presence] [...]` | A key for `oauth-client` (`--client-id`, `--issuer`…, `--max-lifetime`), `dpop` (`--origin`…) or `raw` |
| `agentkey key list ID` / `key delete ID NAME` | List or delete keys |
| `agentkey aauth enroll ID --provider URL --code CODE [--name NAME] [--store S] [--alg A]` | Create the durable key and enroll it. The key is deleted if the provider refuses |
| `agentkey aauth rekey ID --code CODE [--store S]` | Enroll a new durable key under the same agent name, switch to it and delete the old one. Clients and servers stay. Remove the old key's enrollment at the provider |
| `agentkey aauth import ID DIR` | Take over an existing enrolled identity (a folder with `durable.key`, PKCS#8 PEM, and `enrollment.json` with `agent_provider` and `agent`) without re-enrolling |
| `agentkey aauth servers ID [list\|add\|remove\|set] [URL...]` | What the identity's ephemeral keys may sign requests for |
| `agentkey oauth assertion ID [--key K] [--issuer I] [--json]` | Print a signed client assertion (the key and issuer may be left out when there is only one) |
| `agentkey oauth jwks ID [--key K]` | Print the public JWK Set of the identity's `oauth-client` keys, to register with the authorization server |
| `agentkey oauth set ID KEY [--client-id ID] [--issuer I]... [--max-lifetime D]` | Change a key's OAuth settings, for example the `client_id` the server assigned |
| `agentkey grant ID --client NAME [--scope S]... [--out FILE]` | Issue a client token with scopes `keys`, `aauth`, `oauth`, `dpop` (default `aauth`) |
| `agentkey revoke ID --client NAME` | Remove a client; effective immediately |
| `agentkey retire ID [--yes]` | Delete the identity and its keys. AAuth has no revocation endpoint: remove the enrollment at the provider too |

The CLI edits files; a running daemon picks up the change on the next request.

## Local API (v1)

HTTP with JSON over the unix socket `<data>/agentkeyd.sock` (0600). Every call sends
`Authorization: AgentKey <token>`. Policy refusals are `403`.

| Call | Scope | Input → output |
|---|---|---|
| `GET /v1/health` | none | `{version}` |
| `GET /v1/identities/{id}` | any (or the CLI's admin token) | keys (public), AAuth agent, provider, servers, `token_expires_at` |
| `GET /v1/identities/{id}/keys` | `keys` | `{keys}`: name, purpose, store, alg, public JWK |
| `POST /v1/identities/{id}/keys` | `keys` | `{purpose: "aauth-ephemeral"}` → a new in-memory key |
| `POST /v1/identities/{id}/keys/{key}/sign/jws` | `keys` | `{header, claims}` → `{jws}`; agentkey sets `alg`, and `jwk` or `kid` as the purpose requires |
| `POST /v1/identities/{id}/keys/{key}/sign/http-message` | `keys` | `{method, url, headers, body, signature_key: {scheme, jwt}, components}` → `{headers}` |
| `POST /v1/identities/{id}/oauth/client-assertion` | `oauth` | `{key?, issuer?}` → `{assertion, client_assertion_type, expires_at, key, client_id, issuer}` |
| `GET /v1/identities/{id}/oauth/jwks` | any | the `oauth-client` keys' public JWK Set (`?key=` for one) |
| `POST /v1/identities/{id}/aauth/sign-request` | `aauth` | `{method, url, headers, body}` → `{headers}`: the module refreshes the agent token as needed |
| `POST /v1/identities/{id}/aauth/challenge` | `aauth` | `{method, url, status, headers}` → `{action: retry\|fail, reason}` |

`body` is base64 of the exact bytes the client will send; `url` is the exact URL (the signed
`@authority` is its host as sent). Each call goes to the identity's `audit.log` with the client's
name and process id. No call returns a private key.

## Files

| Path | Holds |
|---|---|
| `<data>` | macOS `~/Library/Application Support/agentkey`, Linux `$XDG_DATA_HOME/agentkey`, Windows `%LOCALAPPDATA%\agentkey`; `AGENTKEY_HOME` overrides |
| `<data>/identities/<id>/identity.toml` | Keys (URI, purpose, algorithm, public JWK), AAuth provider, agent, servers, OAuth and DPoP policy settings. No private key |
| `<data>/identities/<id>/<key>.se` | A Secure Enclave key's handle (0600): usable only by this Mac's Secure Enclave |
| `<data>/identities/<id>/<key>.pem` | A key in the **file** store (0600) |
| `<data>/identities/<id>/clients.json` | Client names, token hashes, scopes |
| `<data>/identities/<id>/audit.log` | One line per operation |

## AAuth module

* **Enrollment:** the durable key signs the provider's token request with `hwk`.
* **Refresh:** a new `aauth-ephemeral` key in memory; the durable key signs a naming JWT for it;
  the ephemeral key signs the refresh request with `jkt-jwt`.
* **Requests:** the ephemeral key signs with `jwt`, presenting the agent token, cached until
  5 minutes before its own `exp` on the wall clock.
* **Challenges:** `invalid_input` adds the required components for that origin; `expired_jwt` and
  `revoked_jwt` drop the token; `agent-token` retries; anything needing a person server fails for
  now.

A client with the `keys` scope can run the same flow itself through the core endpoints (an
in-memory key, a naming JWT, signed requests), under the same policies.

## OAuth module (`private_key_jwt`)

1. Create a key for the client: `agentkey key create my-agent gh --purpose oauth-client
   --client-id CLIENT_ID --issuer https://as.example` (ES256 by default, in the Secure Enclave
   when available). `--issuer` is the authorization server's issuer identifier (RFC 8414), not its
   token endpoint; repeat it for each server the key is registered with.
2. Register its public keys with the authorization server: `agentkey oauth jwks my-agent`. Each key
   carries `kid` = its RFC 7638 thumbprint, which assertions also carry.
3. Before each token request, ask for an assertion (`oauth/client-assertion` with the server's
   `issuer`, or `agentkey oauth assertion my-agent --issuer https://as.example`) and send it as
   `client_assertion` with `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.

Each assertion follows RFC 10070: `typ` `client-authentication+jwt`, `iss = sub = client_id`,
`aud` the issuer as its only value, `iat`, a fresh `jti`, and `exp` 60 seconds out (or the key's
`max_lifetime`, if shorter). The `oauth-client` policy refuses anything else, so a client with the
`oauth` scope can't get assertions for another server, for a token endpoint, or with a longer life.

**Name the issuer of the server you are sending to.** When one key is registered with several
servers, a caller that takes the audience from a server's metadata (its token endpoint, say) can be
led to ask for another server's audience, and that server would accept the assertion (audience
injection). The issuer, validated as RFC 8414 §3.3 requires, is the one value that can't be
injected. See [formal/](formal/README.md) for the model and proofs.

Servers that still require the token endpoint URL as `aud` aren't supported. Keys configured
before 0.5.0 (`audiences`) sign nothing until they get issuers: `agentkey oauth set ID KEY --issuer URL`.

## Implementation

The binary depends only on [`go.step.sm/crypto/kms`](https://pkg.go.dev/go.step.sm/crypto/kms)
(key stores) and a TOML parser. JWS, JWKs and thumbprints, RFC 9421 signing, `Content-Digest` and
the needed subset of structured fields are implemented here, in `internal/jose`,
`internal/httpsig` and `internal/sfv`.

## Tests

```bash
make test        # go test ./...: file keys, and the Secure Enclave store against a fake helper
make test-se     # also this Mac's real Secure Enclave (creates, uses and deletes test keys)
```

* **Formats:** JWKs and thumbprints are compared with [aauth-go](https://github.com/aauth-dev/aauth-go);
  RFC 9421 signatures are verified by [yaronf/httpsign](https://github.com/yaronf/httpsign); one
  signature base is checked byte for byte.
* **OAuth module:** assertions verified by [golang-jwt](https://github.com/golang-jwt/jwt) as RFC 7523
  requires; key and issuer selection; issuer-only `aud`; lifetimes; JWKS.
* **Policies:** refusal tests for every purpose (a naming JWT for a foreign key, a foreign `aud`, a
  foreign `htu`, lifetimes, extra claims, wrong schemes and URLs).
* **Secure Enclave store:** the helper protocol against a fake helper (the test binary re-run as
  `agentkey-se` with a software key), and opt-in against the real Secure Enclave.
* **End to end, for file Ed25519, file ES256 and (opt-in) Secure Enclave keys:** aauth-go's agent provider and resource guard run in-process.
  The test enrolls through the CLI, signs through the daemon's socket with the AAuth module and,
  separately, with only the core endpoints (as a client library would), and the resource verifies
  both. It also covers scopes, client assertions (through the core and the OAuth module), DPoP proofs,
revocation and `retire`. A `rekey` test
moves an enrolled identity to a new key and signs again with the same client token.

* **Formal models:** [Tamarin](https://tamarin-prover.com) models of what agentkey promises, in
  [formal/](formal/README.md) (`formal/run.sh`): `private_key_jwt` (the audience injection attack
  and the issuer-only fix) and AAuth (enrollment, refresh, signed requests).

These test-only imports aren't compiled into the binary.

## Using it from an agent

Through a small adapter in the agent's language: before each request to an AAuth server, call
`aauth/sign-request`; on a 401 with `AAuth-Requirement` or `Signature-Error`, call `aauth/challenge`,
and sign again on `retry`. For HTTP clients with an auth hook (Python's `httpx.Auth`, a `fetch`
wrapper), that is a few dozen lines. For OAuth and DPoP, call `sign/jws` with the claims.

Planned: client libraries for Python, TypeScript and Go, and `agentkey mcp-bridge`, a stdio MCP
server that signs for MCP clients that can't be changed.
