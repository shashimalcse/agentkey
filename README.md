# agentkey

An agent's keys, held by a small per-user service that performs **typed signing operations** for
the protocols agents use to prove who they are. The agent can use its keys but never read them.

* **agentkeyd** (`agentkey serve`): one background service per user, serving many identities over
  a local socket.
* **agentkey**: the CLI to enroll identities, grant agents access, and inspect state.

Status: early. AAuth works today, with keys in files. Planned: hardware keys (Secure Enclave, TPM,
Windows), OAuth `private_key_jwt` client assertions and DPoP proofs.

Built on [aauth-go](https://github.com/aauth-dev/aauth-go) (AAuth agent, provider and resource
code) and [`go.step.sm/crypto/kms`](https://pkg.go.dev/go.step.sm/crypto/kms) (one `crypto.Signer`
interface over files, Secure Enclave, TPM, Windows, PKCS#11 and YubiKey).

## Quick start

```bash
go install ./cmd/agentkey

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
| **Identity** | One agent's keys and protocol settings, for example `my-agent`. Identities never share keys |
| **Key** | A private key in a key store, named by a URI, with one **purpose** (`aauth-durable` today; `oauth-client`, `dpop` later) |
| **Operation** | What a caller may ask for. The service builds what it signs; there is no "sign these bytes" |
| **Client** | A program allowed to call an identity, holding a client token (only its SHA-256 is stored) |

## Commands

| Command | Does |
|---|---|
| `agentkey serve` | Run agentkeyd in the foreground |
| `agentkey start` / `stop` | Run it in the background (log in `<data>/agentkeyd.log`) / stop it |
| `agentkey status [ID] [--json]` | The daemon, each identity's agent, provider, token expiry, servers, keys, clients |
| `agentkey identity create\|list\|show ID` | Manage identities |
| `agentkey aauth enroll ID --provider URL --code CODE [--name NAME] [--alg Ed25519\|ES256]` | Create the durable key and enroll it (`hwk`). The key is deleted if the provider refuses |
| `agentkey aauth import ID DIR` | Take over an existing enrolled identity (a folder with `durable.key`, PKCS#8 PEM, and `enrollment.json` with `agent_provider` and `agent`) without re-enrolling |
| `agentkey aauth servers ID [list\|add\|remove\|set] [URL...]` | What the identity may sign for (https; same origin, path prefix) |
| `agentkey grant ID --client NAME [--out FILE]` | Issue a client token (replaces that client's previous one) |
| `agentkey revoke ID --client NAME` | Remove a client; effective immediately |
| `agentkey retire ID [--yes]` | Delete the identity and its keys. AAuth has no revocation endpoint: remove the enrollment at the provider too |

The CLI edits files; a running daemon picks up the change on the next request.

## Local API (v1)

HTTP with JSON over the unix socket `<data>/agentkeyd.sock` (0600). Every call sends
`Authorization: AgentKey <token>`.

| Call | Input | Output |
|---|---|---|
| `GET /v1/health` (no token) | | `{version}` |
| `GET /v1/identities/{id}` | | name, keys (public), AAuth agent, provider, servers, `token_expires_at` |
| `POST /v1/identities/{id}/aauth/sign-request` | `method`, `url`, `headers`, `body` (base64, the exact bytes) | `{headers}` to add: `Signature-Key`, `Signature-Input`, `Signature`, `Content-Digest` |
| `POST /v1/identities/{id}/aauth/challenge` | `method`, `url`, `status`, `headers` of the response | `{action: retry\|fail, reason}` |

A client token works for its identity only. The admin token (`<data>/admin.token`, written by the
daemon for the CLI) can read identity details but not sign. Each operation goes to the identity's
`audit.log` with the client's name and process id.

## Files

| Path | Holds |
|---|---|
| `<data>` | macOS `~/Library/Application Support/agentkey`, Linux `$XDG_DATA_HOME/agentkey`, Windows `%LOCALAPPDATA%\agentkey`; `AGENTKEY_HOME` overrides |
| `<data>/identities/<id>/identity.toml` | Keys (URI, purpose, algorithm, public JWK), AAuth provider, agent, servers. No private key |
| `<data>/identities/<id>/aauth-durable.pem` | The durable key, **file store only** (0600). Hardware stores keep nothing here |
| `<data>/identities/<id>/clients.json` | Client names and token hashes |
| `<data>/identities/<id>/audit.log` | One line per operation |

## AAuth details

* **Durable key:** enrolls with `hwk`, then names each new ephemeral key in a `jkt-jwt` at refresh.
  It never signs a request to a resource.
* **Ephemeral key:** Ed25519, in memory only, new on each daemon start.
* **Agent token:** cached until 5 minutes before its own `exp`, on the wall clock (a monotonic
  deadline goes wrong after a laptop sleeps).
* **Challenges:** `invalid_input` adds the required components for that origin; `expired_jwt` and
  `revoked_jwt` drop the token; `agent-token` retries; anything needing a person server fails for
  now.

## Tests

```bash
go test ./...
```

The end-to-end test runs aauth-go's own agent provider and resource guard in-process: it enrolls
through the CLI, signs through the daemon's real socket, and the resource verifies the request.
It also checks wrong and admin tokens, foreign servers, challenges, revocation and `retire`.

## Using it from an agent

An agent calls the local API directly, or through a small adapter in its own language: before
each request to an AAuth server, `sign-request`; on a 401 with `AAuth-Requirement` or
`Signature-Error`, `challenge`, and sign again on `retry`. For HTTP clients with an auth hook
(Python's `httpx.Auth`, a `fetch` wrapper), that is a few dozen lines.

Planned: client libraries for Python, TypeScript and Go, and `agentkey mcp-bridge`, a stdio MCP
server that signs for MCP clients that can't be changed.
