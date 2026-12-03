# Changelog

All notable changes to agentkey are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/); before 1.0, a minor version may break compatibility.

## [0.7.0] - 2026-12-03

### Added

- Release archives for macOS (Apple silicon, Intel) and Linux (x86-64, ARM64), built by GitHub
  Actions with SHA256SUMS and build attestations.
- npm package `@shashimalcse/agentkey`: `npx @shashimalcse/agentkey start`, or
  `npm install -g @shashimalcse/agentkey`. It bundles the release's programs for every platform,
  has no dependencies, and runs them from a copy in `<data>/bin/<version>` so agentkeyd never runs
  from npm's cache.
- `install.sh`: installs a release for the current user after checking its checksum; `--uninstall`
  removes it and keeps identities.
- [Installing agentkey](docs/install.md).

### Changed

- `agentkey start` restarts a running agentkeyd that is older than the CLI.
- A data folder whose socket path is too long for a unix socket is refused with a clear error.

## [0.6.0] - 2026-12-03

### Security

- An `aauth-ephemeral` key now signs only with the identity's own agent token: the token's `iss`
  must be the identity's provider and its `sub` the identity's agent. Before, any token whose
  `cnf` named the key was accepted, so a compromised client could present a token from another
  provider and make agentkey's key speak for another agent. Found by the AAuth formal model.

### Added

- Tamarin model of AAuth enrollment, refresh and signed requests (`formal/aauth.spthy`).

## [0.5.0] - 2026-12-03

### Changed (breaking)

- OAuth client assertions follow RFC 10070: `aud` is a single issuer identifier, and `typ` is
  `client-authentication+jwt`. Token endpoint URLs and arrays are refused.
- `oauth-client` keys are configured with `issuers` instead of `audiences`. Keys that still have
  `audiences` sign nothing until set with `agentkey oauth set ID KEY --issuer URL`.
- CLI: `--issuer` replaces `--audience`. API: `issuer` replaces `audience`; a request that still
  sends `audience` is refused with `400`.

### Security

- Assertions with a token endpoint audience allowed audience injection when a key is registered
  with more than one server. Found by the OAuth formal model.

### Added

- Tamarin model of `private_key_jwt` and the audience injection attack (`formal/`).

## [0.4.0] - 2026-12-03

### Added

- OAuth module: `POST …/oauth/client-assertion` (scope `oauth`), `GET …/oauth/jwks`, and
  `agentkey oauth assertion|jwks|set`.
- `oauth-client` and `dpop` file keys default to ES256.

## [0.3.0] - 2026-12-03

### Added

- `secure-enclave` key store on macOS, through the `agentkey-se` helper (Swift, CryptoKit); no
  code signing or developer account needed.
- `--store auto|secure-enclave|file` and `--user-presence`.
- `agentkey aauth rekey` to replace an identity's durable key.
- Makefile with `build`, `install`, `test` and `test-se`.

## [0.2.0] - 2026-12-03

### Added

- Protocol-neutral core: JWS and RFC 9421 HTTP message signing, with a policy per key purpose
  (`aauth-durable`, `aauth-ephemeral`, `oauth-client`, `dpop`, `raw`).
- Core API endpoints (`keys`, `sign/jws`, `sign/http-message`) and client scopes.
- `memory` key store for AAuth ephemeral keys.
- `agentkey key create|list|delete` and `agentkey grant --scope`.

### Changed

- AAuth is a module built on the core. JWS, JWK, RFC 9421 and structured fields are implemented
  in this repository; aauth-go is used only in tests.

## [0.1.0] - 2026-12-03

### Added

- agentkeyd, a per-user service on a unix socket, and the `agentkey` CLI.
- Identities with file keys, client tokens and an audit log.
- AAuth enrollment, token refresh and request signing.

[0.7.0]: https://github.com/shashimalcse/agentkey/compare/ce34bac...v0.7.0
[0.6.0]: https://github.com/shashimalcse/agentkey/compare/4c4892c...ce34bac
[0.5.0]: https://github.com/shashimalcse/agentkey/compare/a37859f...4c4892c
[0.4.0]: https://github.com/shashimalcse/agentkey/compare/1623736...a37859f
[0.3.0]: https://github.com/shashimalcse/agentkey/compare/bff60a3...1623736
[0.2.0]: https://github.com/shashimalcse/agentkey/compare/254f615...bff60a3
[0.1.0]: https://github.com/shashimalcse/agentkey/commit/254f615
