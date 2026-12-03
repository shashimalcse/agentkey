# Contributing

Thanks for helping. Bug reports, questions and pull requests are welcome; for a larger change,
please open an issue first so we can agree on the approach.

## Development setup

- Go 1.27 or later
- On macOS, the Swift compiler for the Secure Enclave helper (Xcode or the Command Line Tools)
- Optional: [Tamarin](https://tamarin-prover.com) 1.12 and Maude 3.5 for the formal models

```bash
make build      # bin/agentkey, and on macOS bin/agentkey-se
make install    # into $(go env GOPATH)/bin
```

To try changes without touching your real identities, point agentkey at a scratch directory:

```bash
AGENTKEY_HOME=$(mktemp -d) ./bin/agentkey serve
```

## Tests

```bash
make test       # unit and end-to-end tests; the Secure Enclave store runs against a fake helper
make test-se    # also against this Mac's Secure Enclave (creates, uses and deletes test keys)
```

The end-to-end tests run an AAuth agent provider and resource ([aauth-go](https://github.com/aauth-dev/aauth-go))
in-process and drive the CLI and the daemon's socket. What agentkey signs is verified with
independent implementations: [yaronf/httpsign](https://github.com/yaronf/httpsign) for RFC 9421
and [golang-jwt](https://github.com/golang-jwt/jwt) for client assertions. These are test-only
dependencies and are not compiled into the binary.

## Formal models

The Tamarin models in [`formal/`](formal/README.md) are part of the test suite for policy
changes:

```bash
formal/run.sh   # proves every lemma of every model variant (about a minute)
```

## Guidelines

- **Policies.** A change to what a key may sign goes in `internal/policy`, with a refusal test for
  each new check. If it changes a modelled policy, update the model's oracle rules and run
  `formal/run.sh`.
- **Dependencies.** The binary depends only on `go.step.sm/crypto` and a TOML parser. Please
  discuss new runtime dependencies in an issue first.
- **Docs.** Update the relevant page in [`docs/`](docs/) and add an entry to
  [CHANGELOG.md](CHANGELOG.md) under an `Unreleased` heading.
- **Style.** `gofmt` and `go vet` must be clean.

## Releasing

1. Set `Version` in `internal/server/server.go` and move the changelog's `Unreleased` entries
   under the new version, with the date and a compare link.
2. Check the archives and the npm package build: `make npm` (on a Mac, for the Secure Enclave
   helper; it needs Node.js).
3. Tag and push: `git tag v0.7.0 && git push origin v0.7.0`.

The [release workflow](.github/workflows/release.yml) then tests, builds the archives on macOS,
attests them, creates the GitHub release as a draft with the archives and `SHA256SUMS`, publishes
`@shashimalcse/agentkey` to npm from the same archives, with provenance, and then publishes the
GitHub release.

If the run fails, fix the cause and rerun it. It skips what an earlier run already published, so
the GitHub release and the npm package always hold the same build.

Before the first release, set up publishing to npm once, in one of two ways:

- Create an npm automation token that can publish `@shashimalcse/agentkey`, and add it to the
  repository's Actions secrets as `NPM_TOKEN`.
- Or, once the package exists on npmjs.com, add a trusted publisher for it (this repository and
  `release.yml`). npm then accepts the workflow's OIDC token, and `NPM_TOKEN` can be removed from
  the secrets and the workflow.

## Security issues

Please report vulnerabilities privately; see [Security model](docs/security.md#reporting-a-vulnerability).
