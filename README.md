# agentkey

**Keys for AI agents, held outside the agent.**

agentkey is a small per-user service that holds an agent's private keys and signs on its
behalf. The agent can use its keys but never read them, and every signature is checked against
a policy fixed by what the key is for. A compromised agent process can't copy a key, and can't
get it to sign anything outside that key's purpose.

It speaks the formats agent protocols are built on (JWS and HTTP message signatures, RFC 9421)
and ships with protocol modules for [AAuth](docs/aauth.md) agent identity and
[OAuth `private_key_jwt`](docs/oauth.md) client authentication.

> **Status: experimental (0.x).** Tested on macOS. Configuration and API may change between
> minor versions; see the [changelog](CHANGELOG.md).

## Features

- **Keys the agent can't read.** Private keys live in the macOS Secure Enclave or in a private
  file, behind a local socket. No API returns a private key.
- **A policy per key.** Each key has one purpose, set at creation, that decides what it may sign:
  an AAuth naming JWT only for a key agentkey holds, a client assertion only for a configured
  authorization server, a DPoP proof only for an allowed origin. There is no "sign these bytes".
- **Protocol modules.** AAuth enrollment, token refresh and request signing; OAuth client
  assertions that follow RFC 10070. DPoP proofs through the core.
- **Per-client access.** Each program gets its own token and scopes, can be revoked at once, and
  every call it makes is written to an audit log with its process ID.
- **No infrastructure.** One binary, no containers, no administrator rights.
- **Formally checked.** The signing policies are modelled and proved in
  [Tamarin](formal/README.md); the models found two issues, both fixed.

## Install

On macOS 13+ or Linux (x64, ARM64), with Node.js 18 or later:

```bash
npx @shashimalcse/agentkey start
```

For a permanent `agentkey` command, install the package globally:

```bash
npm install -g @shashimalcse/agentkey
```

Without Node.js, the install script downloads a release, checks it against the release's
checksums and installs it into `~/.local/bin`, for your user only:

```bash
curl -fsSL https://raw.githubusercontent.com/shashimalcse/agentkey/main/install.sh | sh
```

The [release archives](https://github.com/shashimalcse/agentkey/releases) can also be installed by
hand. See [Installing agentkey](docs/install.md) for how agentkeyd runs, upgrading,
uninstalling, verifying a release and building from source.

## Quick start

Start the service, then set up an identity for one of the protocols.

```bash
agentkey start
```

**OAuth client authentication** (`private_key_jwt`): create a key for an authorization server,
register its public key there, and get an assertion for each token request.

```bash
agentkey key create my-agent as --purpose oauth-client \
  --client-id my-agent --issuer https://as.example.com
agentkey oauth jwks my-agent            # register this JWK Set as the client's keys
agentkey oauth assertion my-agent       # a signed client_assertion, valid for 60 seconds
```

**AAuth agent identity**: enroll with an agent provider, list the servers the agent may call, and
give the agent a token for agentkey.

```bash
agentkey aauth enroll my-agent --provider https://provider.example --code <one-time code>
agentkey aauth servers my-agent add https://notes.example/mcp
agentkey grant my-agent --client my-agent --scope aauth --out ~/.my-agent/agentkey.token
```

The agent then asks agentkey to sign each request it sends, over the local API. `agentkey status`
shows each identity, its keys, servers and clients.

## How it works

```
 agent process                 agentkeyd (one per user)                key store
┌─────────────┐  local socket ┌──────────────────────────────┐       ┌───────────────┐
│ HTTP client ├──────────────►│ client token + scope check   │       │ Secure Enclave│
│ or adapter  │  "sign this   │ module (AAuth, OAuth)        │       │ or 0600 file  │
│             │   request"    │ policy for the key's purpose ├──────►│               │
│             │◄──────────────┤ JWS / RFC 9421 signer        │ sign  │               │
└─────────────┘  headers, JWS └──────────────────────────────┘       └───────────────┘
```

- An **identity** is one agent's keys and settings. Identities never share keys.
- A **key** has a **store** (where the private key lives) and a **purpose** (what it may sign).
- A **client** is a program allowed to use an identity, with a token and **scopes**.
- **Modules** build protocol messages from the identity's settings and have the core sign them,
  so the same policies apply whether a module or a client asks.

See [Architecture](docs/architecture.md) for stores, purposes, policies and files.

## Documentation

| Guide | |
|---|---|
| [Installing](docs/install.md) | Install, upgrade, uninstall, verify a release |
| [AAuth](docs/aauth.md) | Enroll an agent, sign requests, refresh tokens, rotate keys |
| [OAuth `private_key_jwt`](docs/oauth.md) | Client assertions for authorization servers |
| [DPoP](docs/dpop.md) | Proof-of-possession proofs through the core |
| [Architecture](docs/architecture.md) | Identities, key stores, purposes and policies, files |
| [Security model](docs/security.md) | What agentkey protects against, and what it doesn't |
| [CLI reference](docs/cli.md) | Every command and flag |
| [API reference](docs/api.md) | The local HTTP API |
| [Formal verification](formal/README.md) | Tamarin models of the signing policies |

## Roadmap

- A DPoP module that builds proofs from the key's settings
- TPM-backed keys on Linux and Windows
- Client libraries for Python, TypeScript and Go, and an MCP bridge for clients that can't be changed
- Windows
- Binding callers to a program (not only a token)

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for building,
testing and running the formal models.

## License

[MIT](LICENSE)
